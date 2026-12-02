# RedosCheck

위험 정규식(ReDoS)을 찾는 **휴리스틱 정적 점검기**. 파이썬 표준 라이브러리만 사용한다.
소스에서 정규식을 추출해 규칙으로 판정하고, `--probe`로 격리된 서브프로세스에서 실제 시간 증가를 한 번 실측한다.

> 휴리스틱이다. 발견은 "위험 신호"이고 "발견 없음"은 안전 보증이 아니다. 오탐·미탐이 있다.

## 실행
```powershell
cd redoscheck
$env:PYTHONPATH = "src"
python -m redoscheck scan samples                         # 마크다운 리포트
python -m redoscheck scan samples --probe --format json   # 실측 포함 JSON
python -m redoscheck scan src --fail-on high              # HIGH가 있으면 종료 코드 1
python -I -m unittest discover -s tests                   # 테스트
```

종료 코드: 0 정상 · 1 `--fail-on` 기준 이상 · 2 입력 오류(없는 경로 등).

## 규칙
| ID | 내용 | 심각도 |
|---|---|---|
| RD001 | 한정자 중첩 `(a+)+`, `(\w+\s?)*` | HIGH / MEDIUM |
| RD002 | 겹치는 대안 `(a\|aa)+`, `(\w\|\d)+` | HIGH / MEDIUM |
| RD003 | 인접 무한 반복 `\d+\d+`, `.*.*` | MEDIUM |
| RD004 | 앵커 없는 `.*` 3개 이상 연쇄 | LOW / MEDIUM |
| RD000 | 분석 불가 패턴 | INFO |

## 구조
```
src/redoscheck/  regex_parser · rules · extract · probe · report · cli · models
samples/         safe.py · risky.py · risky.js · patterns.pat
tests/           test_redoscheck.py (28개)
docs/            요구사항 분석서·명세서, 개발일정표, 포트폴리오, 순서도, 데이터 정의서
```

## 입력
`.py`(`re.*` 호출의 문자열 상수), `.js/.mjs/.cjs/.ts`(정규식 리터럴, `new RegExp("...")`), 패턴 목록(한 줄 하나, `#` 주석). 대상 코드는 읽기만 하고 실행하지 않는다.

## 알려진 한계
유계 반복 미탐, 문자 집합 근사로 인한 오탐, 동적 패턴 미추적, JS 줄 단위 추출, probe는 파이썬 `re` 기준 1회 측정. 자세한 내용은 [포트폴리오](docs/04_포트폴리오.md)의 "한계" 참고.

## 문서
- [요구사항 분석서](docs/01_요구사항분석서.md)
- [요구사항 명세서](docs/02_요구사항명세서.md)
- [개발 일정표](docs/03_개발일정표.md)
- [포트폴리오](docs/04_포트폴리오.md)
- [순서도](docs/05_순서도.md)
- [데이터 정의서](docs/06_데이터정의서.md)
