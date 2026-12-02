"""정적 규칙. 모두 휴리스틱이며 오탐/미탐이 있다(docs/04_포트폴리오.md의 한계 참고).

RD001 한정자 중첩      (a+)+  (a*)*  (\\w+\\s?)*      -> 지수적 백트래킹 가능
RD002 겹치는 대안      (a|a)*  (a|aa)+  (\\w|\\d)+    -> 지수적 백트래킹 가능
RD003 인접 무한 반복   \\d+\\d+  .*.*  a*b*a*          -> 다항(O(n^2) 이상)
RD004 앵커 없는 .* 연쇄 .*a.*b.*c                     -> 다항, 낮은 위험
"""
from __future__ import annotations

from .models import Hit
from .regex_parser import (ALL, Atom, Backref, Group, ParseError, Repeat, Zero, parse)

_ATTACK_PREFS = "a0A_-.1b"
_SUFFIX_CANDIDATES = "!~#@$%&\n\x01"


def nullable(n) -> bool:
    if isinstance(n, Atom):
        return False
    if isinstance(n, (Zero, Backref)):
        return True
    if isinstance(n, Group):
        return any(all(nullable(x) for x in alt) for alt in n.alts)
    if isinstance(n, Repeat):
        return n.lo == 0 or nullable(n.body)
    return True


def charset(n) -> frozenset:
    if isinstance(n, Atom):
        return n.chars
    if isinstance(n, Backref):
        return ALL
    if isinstance(n, Group):
        out: set = set()
        for alt in n.alts:
            for x in alt:
                out |= charset(x)
        return frozenset(out)
    if isinstance(n, Repeat):
        return charset(n.body)
    return frozenset()


def first(n) -> frozenset:
    if isinstance(n, Atom):
        return n.chars
    if isinstance(n, Backref):
        return ALL
    if isinstance(n, Group):
        out: set = set()
        for alt in n.alts:
            out |= firstseq(alt)
        return frozenset(out)
    if isinstance(n, Repeat):
        return first(n.body)
    return frozenset()


def last(n) -> frozenset:
    if isinstance(n, Atom):
        return n.chars
    if isinstance(n, Backref):
        return ALL
    if isinstance(n, Group):
        out: set = set()
        for alt in n.alts:
            out |= lastseq(alt)
        return frozenset(out)
    if isinstance(n, Repeat):
        return last(n.body)
    return frozenset()


def firstseq(seq) -> frozenset:
    out: set = set()
    for x in seq:
        out |= first(x)
        if not nullable(x):
            break
    return frozenset(out)


def lastseq(seq) -> frozenset:
    out: set = set()
    for x in reversed(seq):
        out |= last(x)
        if not nullable(x):
            break
    return frozenset(out)


def unbounded(n) -> bool:
    return isinstance(n, Repeat) and n.hi is None and not n.possessive


def flatten(seq) -> list:
    """수량자 없는 단일 대안 그룹을 펼친다."""
    out: list = []
    for x in seq:
        if isinstance(x, Group) and len(x.alts) == 1 and not x.atomic:
            out.extend(flatten(x.alts[0]))
        else:
            out.append(x)
    return out


def pick_attack(chars: frozenset) -> str:
    for c in _ATTACK_PREFS:
        if ord(c) in chars:
            return c
    for o in range(33, 127):
        if o in chars:
            return chr(o)
    return "a"


def pick_suffix(chars: frozenset) -> str:
    for c in _SUFFIX_CANDIDATES:
        if ord(c) not in chars:
            return c
    return "Ā"


def _literal(alt) -> str | None:
    s = ""
    for x in flatten(alt):
        if isinstance(x, Atom) and len(x.chars) == 1:
            s += chr(next(iter(x.chars)))
        else:
            return None
    return s


# --- 규칙 ---------------------------------------------------------------

def _rd001(r: Repeat, hits: list) -> None:
    if not unbounded(r) or not isinstance(r.body, Group) or r.body.atomic:
        return
    best = None  # (rank, hit)
    for alt in r.body.alts:
        flat = flatten(alt)
        for idx, el in enumerate(flat):
            if not unbounded(el):
                continue
            others = [e for j, e in enumerate(flat) if j != idx]
            mandatory = [e for e in others if not nullable(e)]
            inner = charset(el)
            if not mandatory:
                sev, rank = "HIGH", 3
                why = "반복 그룹 안에 무한 반복이 있고 나머지 요소는 모두 생략 가능"
            else:
                mand = frozenset().union(*(charset(m) for m in mandatory))
                if not (mand & inner):
                    continue
                if mand <= inner:
                    sev, rank = "HIGH", 3
                else:
                    sev, rank = "MEDIUM", 2
                why = "반복 그룹 안의 무한 반복과 필수 요소의 문자 집합이 겹침"
            hit = Hit("RD001", sev,
                      f"한정자 중첩 `{r.text}`: {why} -> 실패 시 지수적 백트래킹 가능(내부 `{el.text}`)",
                      pick_attack(inner), pick_suffix(inner))
            if best is None or rank > best[0]:
                best = (rank, hit)
    if best:
        hits.append(best[1])


def _rd002(r: Repeat, hits: list) -> None:
    if not unbounded(r) or not isinstance(r.body, Group) or r.body.atomic:
        return
    alts = r.body.alts
    if len(alts) < 2:
        return
    fs = [firstseq(a) for a in alts]
    best = None
    for i in range(len(alts)):
        for j in range(i + 1, len(alts)):
            inter = fs[i] & fs[j]
            if not inter:
                continue
            la, lb = _literal(alts[i]), _literal(alts[j])
            if la is not None and lb is not None and (la.startswith(lb) or lb.startswith(la)):
                sev, rank = "HIGH", 3
            else:
                sev, rank = "MEDIUM", 2
            if best is None or rank > best[0]:
                best = (rank, sev, inter, fs[i] | fs[j])
    if best:
        _, sev, inter, union = best
        hits.append(Hit("RD002", sev,
                        f"겹치는 대안 `{r.text}`: 반복되는 대안들의 첫 문자 집합이 겹쳐 같은 입력을 여러 방식으로 분해 가능 -> 지수적 백트래킹 가능",
                        pick_attack(inter), pick_suffix(union)))
        return
    if any(all(nullable(x) for x in a) for a in alts):
        hits.append(Hit("RD002", "MEDIUM",
                        f"빈 대안을 포함한 무한 반복 `{r.text}`: 빈 문자열을 반복해서 매칭할 수 있음",
                        None, None))


def _rd003(seq: list, hits: list) -> None:
    for i, e in enumerate(seq):
        if not unbounded(e):
            continue
        le = last(e)
        for j in range(i + 1, len(seq)):
            f = seq[j]
            if unbounded(f):
                inter = le & first(f)
                if inter:
                    union = charset(e) | charset(f)
                    hits.append(Hit("RD003", "MEDIUM",
                                    f"인접한 무한 반복 `{e.text}` 와 `{f.text}` 가 같은 문자를 겹쳐 매칭 -> O(n^2) 이상 다항 백트래킹",
                                    pick_attack(inter), pick_suffix(union)))
                if not nullable(f):
                    break
                continue
            if nullable(f):
                continue
            break


def _rd004(tree: Group, hits: list) -> None:
    if len(tree.alts) != 1:
        return
    seq = flatten(tree.alts[0])
    anchored = bool(seq) and isinstance(seq[0], Zero) and seq[0].kind in ("anchor^", "anchorA")
    if anchored:
        return
    wide = [e for e in seq if unbounded(e) and len(charset(e)) >= 200]
    if len(wide) >= 3:
        sev = "LOW" if len(wide) == 3 else "MEDIUM"
        hits.append(Hit("RD004", sev,
                        f"앵커 없는 임의문자 무한 반복 {len(wide)}개 연쇄 -> 실패 입력에서 O(n^{len(wide)}) 다항 시간",
                        None, None))


def _visit(node, hits: list) -> None:
    if isinstance(node, Repeat):
        _rd001(node, hits)
        _rd002(node, hits)
        _visit(node.body, hits)
    elif isinstance(node, Group):
        for alt in node.alts:
            _rd003(flatten(alt), hits)
            for x in alt:
                _visit(x, hits)


def analyze(pattern: str) -> list:
    """패턴 하나를 분석한다. 파싱 불가면 ParseError."""
    tree = parse(pattern)
    hits: list = []
    _visit(tree, hits)
    _rd004(tree, hits)
    return hits


__all__ = ["analyze", "ParseError"]
