"""CLI: redoscheck scan PATH... [--probe] [--format md|json] [--fail-on low|medium|high]

종료 코드: 0 정상, 1 --fail-on 기준 이상 발견, 2 입력 오류(없는 경로, 검사할 파일 없음).
"""
from __future__ import annotations
import argparse
import sys
from pathlib import Path

from .extract import collect_files, extract_file
from .models import SEVERITY_ORDER, Finding
from .probe import DEFAULT_NS, DEFAULT_TIMEOUT, probe_pattern
from .regex_parser import ParseError
from .report import build_result, to_json, to_markdown
from .rules import analyze

EXIT_OK, EXIT_FAIL, EXIT_INPUT = 0, 1, 2
PROBE_MIN_SEVERITY = "MEDIUM"


def scan(paths, probe: bool = False, probe_timeout: float = DEFAULT_TIMEOUT,
         probe_ns=DEFAULT_NS) -> dict:
    files, missing = collect_files(paths)
    if missing:
        raise FileNotFoundError(", ".join(missing))
    if not files:
        raise FileNotFoundError("검사할 파일이 없음")
    findings: list = []
    errors: list = []
    total = skipped = 0
    for fp in files:
        ex = extract_file(Path(fp))
        errors += ex.errors
        skipped += ex.dynamic_skipped
        total += len(ex.patterns)
        for ref in ex.patterns:
            try:
                hits = analyze(ref.pattern)
            except ParseError as e:
                findings.append(Finding(ref.file, ref.line, ref.pattern, "RD000", "INFO",
                                        f"분석 불가: {e}", ref.source))
                continue
            for h in hits:
                findings.append(Finding(ref.file, ref.line, ref.pattern, h.rule, h.severity,
                                        h.message, ref.source, h.attack, h.suffix))
    if probe:
        cache: dict = {}
        for f in findings:
            if f.attack is None or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[PROBE_MIN_SEVERITY]:
                continue
            if f.pattern not in cache:
                cache[f.pattern] = probe_pattern(f.pattern, f.attack, f.suffix or "!",
                                                 probe_ns, probe_timeout)
            f.probe = dict(cache[f.pattern])
    return build_result(len(files), total, skipped, findings, errors, probe)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="redoscheck", description="위험 정규식(ReDoS) 휴리스틱 점검기")
    sub = p.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="파일/디렉터리의 정규식을 점검")
    sc.add_argument("paths", nargs="+")
    sc.add_argument("--probe", action="store_true", help="위험 판정 패턴을 서브프로세스에서 실측")
    sc.add_argument("--probe-timeout", type=float, default=DEFAULT_TIMEOUT)
    sc.add_argument("--format", choices=["md", "json"], default="md")
    sc.add_argument("--fail-on", choices=["low", "medium", "high"], default=None)
    args = p.parse_args(argv)
    try:
        result = scan(args.paths, args.probe, args.probe_timeout)
    except FileNotFoundError as e:
        print(f"입력 오류: {e}", file=sys.stderr)
        return EXIT_INPUT
    print(to_json(result) if args.format == "json" else to_markdown(result))
    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER[f["severity"]] >= floor for f in result["findings"]):
            return EXIT_FAIL
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
