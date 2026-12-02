import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from redoscheck.cli import main, scan
from redoscheck.extract import collect_files, extract_file
from redoscheck.probe import (VERDICT_FLAT, probe_pattern)
from redoscheck.regex_parser import ParseError, parse
from redoscheck.rules import analyze

SAMPLES = ROOT / "samples"


def rules_of(pattern):
    return {(h.rule, h.severity) for h in analyze(pattern)}


class TestParser(unittest.TestCase):
    def test_parse_ok(self):
        for p in [r"^[a-z0-9_]{3,16}$", r"(?:ab)+", r"(?P<n>\d+)(,(?P=n))*",
                  r"(?i)abc", r"a{,3}", r"x{", r"[]a]", r"(?>a+)+$", r"(?<=a)b", r"a++"]:
            parse(p)

    def test_parse_errors(self):
        for p in ["(", "[abc", "a)", "*a", "(?Q)", "\\", "[z-a]", "a" * 2001]:
            with self.assertRaises(ParseError, msg=p):
                parse(p)

    def test_repeat_text_recorded(self):
        tree = parse(r"^(a+)+$")
        rep = tree.alts[0][1]
        self.assertEqual(rep.text, "(a+)+")


class TestRules(unittest.TestCase):
    def test_nested_quantifier_high(self):
        for p in [r"^(a+)+$", r"(a*)*b", r"^(\w+\s?)*$", r"(x+x+)+y", r"(.*a)+$", r"(a+|b)+$"]:
            self.assertIn(("RD001", "HIGH"), rules_of(p), p)

    def test_overlapping_alternation(self):
        self.assertIn(("RD002", "HIGH"), rules_of(r"(a|aa)+$"))
        self.assertIn(("RD002", "HIGH"), rules_of(r"(a|a)*"))
        self.assertIn(("RD002", "MEDIUM"), rules_of(r"(\w|\d)+$"))
        self.assertIn(("RD002", "MEDIUM"), rules_of(r"(a|)*b"))

    def test_adjacent_repeats(self):
        for p in [r"\d+\d+$", r".*.*x", r"a*b*a*c", r"\d+\.?\d*x"]:
            self.assertIn(("RD003", "MEDIUM"), rules_of(p), p)

    def test_dot_chain_unanchored_only(self):
        self.assertIn(("RD004", "LOW"), rules_of(r".*a.*b.*c"))
        self.assertIn(("RD004", "MEDIUM"), rules_of(r".*a.*b.*c.*d"))
        self.assertFalse(any(r == "RD004" for r, _ in rules_of(r"^.*a.*b.*c")))
        self.assertFalse(any(r == "RD004" for r, _ in rules_of(r".*a.*b")))

    def test_safe_patterns_have_no_findings(self):
        safe = [r"^[a-z0-9_]{3,16}$", r"^\d{4}-\d{2}-\d{2}$", r"(\d+,)+\d+",
                r"^[\w.+-]+@[\w-]+\.[\w.]+$", r"^(?:[0-9a-f]{2})+$", r"(?:ab)+",
                r"a{2,5}b", r"(?>a+)+$", r"(a+){2}", r"^[^,]*,[^,]*$", r"(?P<n>\d+)(,(?P=n))*"]
        for p in safe:
            self.assertEqual(analyze(p), [], p)

    def test_possessive_not_flagged(self):
        self.assertEqual(analyze(r"(?:a++)+$"), [])

    def test_attack_chars_are_consistent(self):
        h = analyze(r"^(a+)+$")[0]
        self.assertEqual(h.attack, "a")
        self.assertNotEqual(h.suffix, "a")

    def test_known_false_negative_is_documented_behavior(self):
        # 한정자가 {1,50}처럼 유계이면 점검기는 놓친다(한계 문서화 대상).
        self.assertEqual(analyze(r"(.*a){12}"), [])


class TestExtract(unittest.TestCase):
    def test_python_static_and_dynamic(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "m.py"
            f.write_text('import re\nA = re.compile(r"(a+)+")\n'
                         'B = re.match(pattern="x+", string="x")\nC = re.compile(p + "x")\n'
                         'D = other.compile("zz")\n', encoding="utf-8")
            ex = extract_file(f)
            self.assertEqual([(r.line, r.pattern) for r in ex.patterns], [(2, "(a+)+"), (3, "x+")])
            self.assertEqual(ex.dynamic_skipped, 1)

    def test_python_syntax_error_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "bad.py"
            f.write_text("def (:\n", encoding="utf-8")
            ex = extract_file(f)
            self.assertEqual(ex.patterns, [])
            self.assertEqual(len(ex.errors), 1)

    def test_js_literal_and_regexp_ctor(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.js"
            f.write_text('const a = /^(x+)+$/g;\nconst b = new RegExp("(\\\\d+)*y");\n'
                         'const c = total / 2 / 3;\n// /fake+/\n', encoding="utf-8")
            pats = [(r.line, r.pattern) for r in extract_file(f).patterns]
            self.assertEqual(pats, [(1, "^(x+)+$"), (2, "(\\d+)*y")])

    def test_pattern_list_skips_comments_and_blank(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.pat"
            f.write_text("# c\n\nabc\n  # c2\n(a+)+\n", encoding="utf-8")
            self.assertEqual([(r.line, r.pattern) for r in extract_file(f).patterns],
                             [(3, "abc"), (5, "(a+)+")])

    def test_collect_files_missing_and_dir(self):
        files, missing = collect_files([str(SAMPLES), str(SAMPLES / "nope")])
        self.assertEqual(len(missing), 1)
        self.assertEqual(sorted(p.name for p in files),
                         ["patterns.pat", "risky.js", "risky.py", "safe.py"])


class TestProbe(unittest.TestCase):
    def test_exponential_pattern_is_observed(self):
        r = probe_pattern(r"(a+)+$", "a", "!", ns=(16, 20, 24, 28, 32, 36), timeout=1.0)
        self.assertTrue(r["measured_once"])
        self.assertTrue(r["timed_out"] or r["points"][-1]["seconds"] > 0.05, r)
        self.assertTrue(r["verdict"].startswith("급증 관찰"), r)

    def test_fibonacci_growth_alt_is_observed(self):
        # (a|aa)+$ 는 n이 2 늘 때마다 약 2.6배 — 타임아웃 없이도 급증으로 판정돼야 한다.
        r = probe_pattern(r"(a|aa)+$", "a", "!", ns=(16, 18, 20, 22, 24, 26, 28), timeout=5.0)
        self.assertFalse(r["timed_out"], r)
        self.assertEqual(r["verdict"], "급증 관찰", r)

    def test_flat_pattern_not_flagged(self):
        r = probe_pattern(r"a+b", "a", "!", ns=(16, 20, 24), timeout=3.0)
        self.assertFalse(r["timed_out"])
        self.assertEqual(len(r["points"]), 3)
        self.assertEqual(r["verdict"], VERDICT_FLAT)

    def test_compile_error_reported(self):
        r = probe_pattern("(", "a", "!", ns=(16,), timeout=3.0)
        self.assertEqual(r["verdict"], "측정 실패")
        self.assertIn("compile", r["error"])

    def test_probe_runs_in_subprocess_and_returns_on_timeout(self):
        import time
        t0 = time.monotonic()
        probe_pattern(r"(a+)+$", "a", "!", ns=(40,), timeout=0.5)
        self.assertLess(time.monotonic() - t0, 5.0)


class TestScanAndCli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_scan_sample_counts(self):
        r = scan([str(SAMPLES)])
        s = r["summary"]
        self.assertEqual((s["files_scanned"], s["patterns_total"], s["dynamic_skipped"]), (4, 19, 1))
        self.assertEqual(s["by_severity"], {"HIGH": 7, "MEDIUM": 2, "LOW": 1, "INFO": 1})
        self.assertTrue(r["heuristic"])

    def test_safe_file_has_no_findings(self):
        self.assertEqual(scan([str(SAMPLES / "safe.py")])["findings"], [])

    def test_unparseable_pattern_is_info_not_crash(self):
        r = scan([str(SAMPLES / "patterns.pat")])
        rd000 = [f for f in r["findings"] if f["rule"] == "RD000"]
        self.assertEqual(len(rd000), 1)
        self.assertEqual(rd000[0]["severity"], "INFO")

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("scan", str(SAMPLES / "safe.py"), "--fail-on", "low")[0], 0)
        self.assertEqual(self.run_cli("scan", str(SAMPLES / "risky.py"), "--fail-on", "high")[0], 1)
        self.assertEqual(self.run_cli("scan", str(SAMPLES / "risky.py"))[0], 0)
        code, _, err = self.run_cli("scan", str(SAMPLES / "missing.py"))
        self.assertEqual(code, 2)
        self.assertIn("입력 오류", err)

    def test_json_output_schema(self):
        code, out, _ = self.run_cli("scan", str(SAMPLES), "--format", "json")
        data = json.loads(out)
        self.assertEqual(set(data), {"tool", "version", "heuristic", "summary", "findings", "errors"})
        self.assertEqual(set(data["findings"][0]),
                         {"file", "line", "pattern", "source", "rule", "severity", "message", "probe"})
        self.assertEqual(set(data["summary"]),
                         {"files_scanned", "patterns_total", "dynamic_skipped",
                          "findings_total", "by_severity", "probe_enabled"})

    def test_markdown_states_heuristic(self):
        _, out, _ = self.run_cli("scan", str(SAMPLES / "risky.py"))
        self.assertIn("휴리스틱", out)
        self.assertIn("RD001", out)

    def test_probe_attaches_result_only_to_medium_and_above(self):
        r = scan([str(SAMPLES / "risky.py")], probe=True, probe_timeout=1.0,
                 probe_ns=(16, 20, 24, 28, 32))
        by_rule = {}
        for f in r["findings"]:
            by_rule.setdefault(f["rule"], []).append(f)
        self.assertTrue(all(f["probe"] for f in by_rule["RD001"]))
        self.assertTrue(all(f["probe"] is None for f in by_rule["RD004"]))
        nested = [f for f in by_rule["RD001"] if f["pattern"] == "^(a+)+$"][0]
        self.assertTrue(nested["probe"]["verdict"].startswith("급증 관찰"), nested["probe"])


if __name__ == "__main__":
    unittest.main()
