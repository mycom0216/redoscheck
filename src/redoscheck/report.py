"""리포트 생성(JSON/마크다운). 필드 정의는 docs/06_데이터정의서.md와 일치해야 한다."""
from __future__ import annotations
import json

from . import __version__
from .models import SEVERITY_ORDER

DISCLAIMER = ("이 도구는 휴리스틱 정적 분석이다. 위험 신호를 알려줄 뿐 취약점을 증명하지 않으며, "
              "오탐(안전한 패턴을 위험으로 판정)과 미탐(위험한 패턴을 놓침)이 모두 있다.")


def build_result(files_scanned: int, patterns_total: int, dynamic_skipped: int,
                 findings: list, errors: list, probe_enabled: bool) -> dict:
    # 검사 결과가 같은 입력에서 같은 순서로 나오도록 위치·심각도·규칙을 순차 기준으로 사용한다. 보고서 비교 시 발견 순서만 바뀌어 생기는 차이를 줄인다.
    ordered = sorted(findings, key=lambda f: (f.file, f.line, -SEVERITY_ORDER[f.severity], f.rule))
    by_sev = {s: 0 for s in ("HIGH", "MEDIUM", "LOW", "INFO")}
    for f in ordered:
        by_sev[f.severity] += 1
    return {
        "tool": "redoscheck",
        "version": __version__,
        "heuristic": True,
        "summary": {
            "files_scanned": files_scanned,
            "patterns_total": patterns_total,
            "dynamic_skipped": dynamic_skipped,
            "findings_total": len(ordered),
            "by_severity": by_sev,
            "probe_enabled": probe_enabled,
        },
        "findings": [{
            "file": f.file, "line": f.line, "pattern": f.pattern, "source": f.source,
            "rule": f.rule, "severity": f.severity, "message": f.message, "probe": f.probe,
        } for f in ordered],
        "errors": list(errors),
    }


def to_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2)


# 파일명과 메시지는 Markdown 문법과 겹칠 수 있다. 표의 열이나 코드 구분이 깨지지 않도록 사람이 읽는 출력에서만 문자를 변환한다.
def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'").replace("\n", "\\n")


# 검사 결과를 사람이 읽기 쉬운 표로 옮기는 출력 계층입니다. 대상을 직접 실행해서 성능을 확인하지는 않습니다.
# 패턴 원문에 표 구분자나 줄바꿈이 있을 때도 셀이 깨지지 않는지 리포터 테스트에서 확인할 수 있습니다.
def to_markdown(result: dict) -> str:
    s = result["summary"]
    sev = s["by_severity"]
    out = ["# RedosCheck 리포트", "", f"> {DISCLAIMER}", "",
           "| 항목 | 값 |", "|---|---|",
           f"| 검사한 파일 | {s['files_scanned']} |",
           f"| 추출한 패턴 | {s['patterns_total']} |",
           f"| 동적 패턴(건너뜀) | {s['dynamic_skipped']} |",
           f"| 발견 합계 | {s['findings_total']} |",
           f"| HIGH / MEDIUM / LOW / INFO | {sev['HIGH']} / {sev['MEDIUM']} / {sev['LOW']} / {sev['INFO']} |",
           f"| probe 실측 | {'사용' if s['probe_enabled'] else '미사용'} |", ""]
    if result["findings"]:
        out += ["## 발견 사항", "", "| 위치 | 규칙 | 심각도 | 패턴 | 설명 |", "|---|---|---|---|---|"]
        for f in result["findings"]:
            out.append(f"| {_cell(f['file'])}:{f['line']} | {f['rule']} | {f['severity']} | "
                       f"`{_cell(f['pattern'])}` | {_cell(f['message'])} |")
        out.append("")
    else:
        out += ["발견 사항 없음.", ""]
    probed = [f for f in result["findings"] if f["probe"]]
    if probed:
        out += ["## probe 실측 (한 번 측정한 값, 환경에 따라 다름)", ""]
        seen = set()
        for f in probed:
            if f["pattern"] in seen:
                continue
            seen.add(f["pattern"])
            p = f["probe"]
            out.append(f"### `{_cell(f['pattern'])}` — {p['verdict']}")
            if p["error"]:
                out += ["", f"- 오류: {_cell(p['error'])}", ""]
                continue
            out += ["", f"타임아웃 {p['timeout_sec']}초, 반복 문자 {p['attack_char']!r}, 접미 문자 {p['suffix_char']!r}",
                    "", "| n | 소요 시간(초) |", "|---|---|"]
            for pt in p["points"]:
                out.append(f"| {pt['n']} | {pt['seconds']:.6f} |")
            if p["timed_out"]:
                out.append("| (이후) | 타임아웃으로 중단 |")
            out.append("")
    # 지적이 없는 것과 일부 파일을 점검하지 못한 것은 다르다. 경고 목록을 따로 표시해 발견 건수가 0이라는 이유만으로 성공이라고 보지 않게 한다.
    if result["errors"]:
        out += ["## 경고/오류", ""] + [f"- {_cell(e)}" for e in result["errors"]] + [""]
    return "\n".join(out)
