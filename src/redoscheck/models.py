"""공용 데이터 모델."""
from __future__ import annotations
from dataclasses import dataclass, field

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


# 심각도는 알파벳순이 아니라 서비스가 정의한 수치 순서로 비교한다. 출력 임계값을 공통 함수로 유지해 해석이 엇갈리지 않게 한다.
def sev_at_least(sev: str, floor: str) -> bool:
    return SEVERITY_ORDER[sev] >= SEVERITY_ORDER[floor]


@dataclass(frozen=True)
class Hit:
    """analyze()가 돌려주는 규칙 적중 한 건."""
    rule: str
    severity: str
    message: str
    attack: str | None = None   # probe용 반복 문자
    suffix: str | None = None   # probe용 실패 유도 접미 문자


@dataclass(frozen=True)
# 정적 점검 결과에 소스 경로와 줄을 연결하는 값 객체다. 패턴 문자열이 같아도 코드의 다른 위치에 각각 존재할 수 있다.
class PatternRef:
    file: str
    line: int
    pattern: str
    source: str  # py | js | list


@dataclass
class Finding:
    file: str
    line: int
    pattern: str
    rule: str
    severity: str
    message: str
    source: str = ""
    attack: str | None = field(default=None, repr=False)
    suffix: str | None = field(default=None, repr=False)
    probe: dict | None = None
