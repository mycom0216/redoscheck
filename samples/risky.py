"""위험 신호가 있는 정규식 모음 (RedosCheck 샘플, 일부러 만든 예시)."""
import re

NESTED = re.compile(r"^(a+)+$")                 # RD001 HIGH
NESTED_WORDS = re.compile(r"^(\w+\s?)*$")       # RD001 HIGH
OVERLAP_SUFFIX = re.compile(r"(x+x+)+y")        # RD001 HIGH
ALT_PREFIX = re.compile(r"(a|aa)+$")            # RD002 HIGH
ADJACENT = re.compile(r"\d+\d+$")               # RD003 MEDIUM
DOT_CHAIN = re.compile(r".*foo.*bar.*baz")      # RD004 LOW

prefix = input()
DYNAMIC = re.compile(prefix + "x")              # 동적 패턴: 건너뜀
