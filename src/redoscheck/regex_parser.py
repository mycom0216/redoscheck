"""최소 정규식 파서.

휴리스틱 분석에 필요한 구조(문자 집합, 그룹, 반복)만 뽑는다. 완전한 정규식 엔진이 아니다.
지원하지 못하는 구문은 ParseError로 알리고, 호출자는 "분석 불가(INFO)"로 처리한다.
문자 집합은 코드포인트 0..255와 "그 이상" 버킷(256)으로 근사한다.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field

MAX_PATTERN_LEN = 2000
MAX_DEPTH = 40


class ParseError(Exception):
    pass


ALL = frozenset(range(257))
DIGIT = frozenset(range(48, 58))
WORD = frozenset(list(range(48, 58)) + list(range(65, 91)) + list(range(97, 123)) + [95])
SPACE = frozenset([9, 10, 11, 12, 13, 32])
_ESC_CHARS = {"n": 10, "t": 9, "r": 13, "f": 12, "v": 11, "a": 7, "0": 0}
_BRACE = re.compile(r"\{(\d*)(,(\d*))?\}")
_FLAGS = re.compile(r"\?([aiLmsux]*)(?:-([imsx]*))?([):])")


@dataclass(frozen=True)
class Atom:
    chars: frozenset


@dataclass(frozen=True)
class Zero:
    """폭이 0인 요소(앵커, 경계, 룩어라운드, 인라인 플래그)."""
    kind: str


@dataclass(frozen=True)
class Backref:
    pass


@dataclass(frozen=True)
class Group:
    alts: tuple
    atomic: bool = False
    capturing: bool = True


@dataclass(frozen=True)
class Repeat:
    body: object
    lo: int
    hi: int | None
    lazy: bool = False
    possessive: bool = False
    text: str = field(default="", compare=False)


def _cp(c: str) -> int:
    o = ord(c)
    return o if o < 256 else 256


def _cpi(o: int) -> int:
    return o if o < 256 else 256


def _class_escape(c: str):
    if c == "d":
        return DIGIT
    if c == "D":
        return ALL - DIGIT
    if c == "w":
        return WORD
    if c == "W":
        return ALL - WORD
    if c == "s":
        return SPACE
    if c == "S":
        return ALL - SPACE
    return None


class _Parser:
    def __init__(self, s: str):
        self.s = s
        self.i = 0
        self.depth = 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def parse(self) -> Group:
        alts = self.alts()
        if self.i < len(self.s):
            raise ParseError("짝이 맞지 않는 ')'")
        return Group(tuple(alts), capturing=False)

    def alts(self) -> list:
        res = [self.seq()]
        while self.peek() == "|":
            self.i += 1
            res.append(self.seq())
        return res

    def seq(self) -> tuple:
        out = []
        while self.i < len(self.s) and self.s[self.i] not in "|)":
            start = self.i
            node = self.atom()
            node = self.quant(node, start)
            out.append(node)
        return tuple(out)

    def quant(self, node, start: int):
        c = self.peek()
        if c == "*":
            lo, hi = 0, None
            self.i += 1
        elif c == "+":
            lo, hi = 1, None
            self.i += 1
        elif c == "?":
            lo, hi = 0, 1
            self.i += 1
        elif c == "{":
            m = _BRACE.match(self.s, self.i)
            if not m or not (m.group(1) or m.group(2)):
                return node
            lo = int(m.group(1)) if m.group(1) else 0
            if m.group(2) is None:
                hi = lo
            else:
                hi = int(m.group(3)) if m.group(3) else None
            self.i = m.end()
        else:
            return node
        lazy = poss = False
        if self.peek() == "?":
            lazy = True
            self.i += 1
        elif self.peek() == "+":
            poss = True
            self.i += 1
        if isinstance(node, Zero):
            return node
        return Repeat(node, lo, hi, lazy, poss, self.s[start:self.i])

    def atom(self):
        c = self.s[self.i]
        if c == "(":
            return self.group()
        if c == "[":
            return self.cls()
        if c == ".":
            self.i += 1
            return Atom(ALL - {10})
        if c == "^":
            self.i += 1
            return Zero("anchor^")
        if c == "$":
            self.i += 1
            return Zero("anchor$")
        if c == "\\":
            return self.escape()
        if c in "*+?":
            raise ParseError("앞에 대상이 없는 한정자")
        self.i += 1
        return Atom(frozenset([_cp(c)]))

    def hexval(self, n: int) -> int:
        h = self.s[self.i:self.i + n]
        if len(h) != n or not re.fullmatch(r"[0-9a-fA-F]+", h):
            raise ParseError("잘못된 16진수 이스케이프")
        self.i += n
        return int(h, 16)

    def escape(self):
        self.i += 1
        if self.i >= len(self.s):
            raise ParseError("끝에 남은 역슬래시")
        c = self.s[self.i]
        self.i += 1
        cls = _class_escape(c)
        if cls is not None:
            return Atom(cls)
        if c in "bB":
            return Zero("boundary")
        if c in "AZz":
            return Zero("anchor" + c)
        if c in "123456789":
            return Backref()
        if c == "k":
            if self.peek() == "<":
                j = self.s.find(">", self.i)
                if j < 0:
                    raise ParseError("잘못된 \\k 참조")
                self.i = j + 1
            return Backref()
        if c in "pP":
            if self.peek() == "{":
                j = self.s.find("}", self.i)
                if j < 0:
                    raise ParseError("잘못된 \\p 속성")
                self.i = j + 1
            return Atom(ALL)
        if c in _ESC_CHARS:
            return Atom(frozenset([_ESC_CHARS[c]]))
        if c == "x":
            return Atom(frozenset([_cpi(self.hexval(2))]))
        if c == "u":
            return Atom(frozenset([_cpi(self.hexval(4))]))
        return Atom(frozenset([_cp(c)]))

    def cls_item(self):
        c = self.s[self.i]
        if c != "\\":
            self.i += 1
            return frozenset([_cp(c)]), ord(c)
        self.i += 1
        if self.i >= len(self.s):
            raise ParseError("끝에 남은 역슬래시")
        e = self.s[self.i]
        self.i += 1
        s = _class_escape(e)
        if s is not None:
            return s, None
        if e == "b":
            return frozenset([8]), 8
        if e in _ESC_CHARS:
            v = _ESC_CHARS[e]
            return frozenset([v]), v
        if e == "x":
            v = self.hexval(2)
            return frozenset([_cpi(v)]), v
        if e == "u":
            v = self.hexval(4)
            return frozenset([_cpi(v)]), v
        return frozenset([_cp(e)]), ord(e)

    def cls(self):
        self.i += 1
        negate = False
        if self.peek() == "^":
            negate = True
            self.i += 1
        chars: set = set()
        first = True
        while True:
            if self.i >= len(self.s):
                raise ParseError("닫히지 않은 문자 클래스")
            if self.s[self.i] == "]" and not first:
                self.i += 1
                break
            first = False
            lo_set, lo_cp = self.cls_item()
            if (lo_cp is not None and self.peek() == "-"
                    and self.i + 1 < len(self.s) and self.s[self.i + 1] != "]"):
                self.i += 1
                hi_set, hi_cp = self.cls_item()
                if hi_cp is None:
                    chars |= lo_set | {45} | hi_set
                elif hi_cp < lo_cp:
                    raise ParseError("문자 클래스 범위가 뒤집힘")
                else:
                    chars.update(range(lo_cp, min(hi_cp, 255) + 1))
                    if hi_cp > 255:
                        chars.add(256)
            else:
                chars |= lo_set
        res = frozenset(chars)
        return Atom(ALL - res if negate else res)

    def group(self):
        self.i += 1
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ParseError("그룹 중첩 깊이 초과")
        capturing, atomic, look = True, False, False
        if self.peek() == "?":
            rest = self.s[self.i + 1:self.i + 4]
            if rest.startswith(":"):
                capturing = False
                self.i += 2
            elif rest.startswith(">"):
                capturing, atomic = False, True
                self.i += 2
            elif rest.startswith(("=", "!")):
                look = True
                self.i += 2
            elif rest.startswith(("<=", "<!")):
                look = True
                self.i += 3
            elif rest.startswith("P="):
                j = self.s.find(")", self.i)
                if j < 0:
                    raise ParseError("닫히지 않은 그룹")
                self.i = j + 1
                self.depth -= 1
                return Backref()
            elif rest.startswith(("P<", "<")):
                j = self.s.find(">", self.i)
                if j < 0:
                    raise ParseError("잘못된 이름 있는 그룹")
                self.i = j + 1
            elif rest.startswith("#"):
                j = self.s.find(")", self.i)
                if j < 0:
                    raise ParseError("닫히지 않은 주석 그룹")
                self.i = j + 1
                self.depth -= 1
                return Zero("comment")
            else:
                m = _FLAGS.match(self.s, self.i)
                if not m:
                    raise ParseError("지원하지 않는 그룹 구문")
                self.i = m.end()
                if m.group(3) == ")":
                    self.depth -= 1
                    return Zero("flag")
                capturing = False
        alts = self.alts()
        if self.peek() != ")":
            raise ParseError("닫히지 않은 그룹")
        self.i += 1
        self.depth -= 1
        if look:
            return Zero("look")
        return Group(tuple(alts), atomic=atomic, capturing=capturing)


def parse(pattern: str) -> Group:
    if len(pattern) > MAX_PATTERN_LEN:
        raise ParseError(f"패턴이 너무 길다({len(pattern)}자 > {MAX_PATTERN_LEN}자)")
    return _Parser(pattern).parse()
