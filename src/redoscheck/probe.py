"""--probe: 위험 판정 패턴을 서브프로세스에서 실제로 돌려 시간 증가를 실측한다.

- 반드시 별도 프로세스 + 전체 타임아웃으로 격리한다(부모 프로세스는 멈추지 않는다).
- 측정은 한 번뿐이며 기계/부하에 따라 달라진다. 자동 생성한 공격 입력이라
  "급증 미관찰"이 안전을 뜻하지 않는다.
- 파이썬 re로 측정한다. JS 패턴은 참고용이다.
"""
from __future__ import annotations
import json
import subprocess
import sys

DEFAULT_NS = tuple(range(16, 27, 2))
DEFAULT_TIMEOUT = 2.0

VERDICT_RISING = "급증 관찰"
VERDICT_TIMEOUT = "급증 관찰(타임아웃)"
VERDICT_FLAT = "급증 미관찰"
VERDICT_FAIL = "측정 실패"

_CHILD = r'''
import json, re, sys, time
req = json.loads(sys.stdin.read())
try:
    rx = re.compile(req["pattern"])
except re.error as e:
    print(json.dumps({"error": "compile: " + str(e)}), flush=True)
    sys.exit(0)
for n in req["ns"]:
    s = req["attack"] * n + req["suffix"]
    t0 = time.perf_counter()
    rx.match(s)
    dt = time.perf_counter() - t0
    print(json.dumps({"n": n, "seconds": dt}), flush=True)
'''


def probe_pattern(pattern: str, attack: str, suffix: str,
                  ns=DEFAULT_NS, timeout: float = DEFAULT_TIMEOUT) -> dict:
    result = {
        "measured_once": True,
        "timeout_sec": timeout,
        "attack_char": attack,
        "suffix_char": suffix,
        "points": [],
        "timed_out": False,
        "verdict": VERDICT_FAIL,
        "error": None,
    }
    req = json.dumps({"pattern": pattern, "attack": attack, "suffix": suffix, "ns": list(ns)})
    proc = subprocess.Popen([sys.executable, "-I", "-c", _CHILD],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        out, err = proc.communicate(req, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        result["timed_out"] = True
    for line in (out or "").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "error" in row:
            result["error"] = row["error"]
        elif "n" in row:
            result["points"].append({"n": row["n"], "seconds": row["seconds"]})
    if result["error"]:
        return result
    if not result["points"] and not result["timed_out"]:
        result["error"] = (err or "측정 결과 없음").strip()[:200]
        return result
    result["verdict"] = _verdict(result)
    return result


def _verdict(r: dict) -> str:
    if r["timed_out"]:
        return VERDICT_TIMEOUT
    pts = r["points"]
    if len(pts) >= 3:
        base = max(pts[0]["seconds"], 1e-6)
        last = pts[-1]["seconds"]
        if last >= 0.01 and last / base >= 20:
            return VERDICT_RISING
    return VERDICT_FLAT
