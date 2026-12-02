"""소스/패턴 파일에서 정규식 문자열을 추출한다."""
from __future__ import annotations
import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import PatternRef

RE_FUNCS = {"compile", "match", "search", "fullmatch", "sub", "subn",
            "findall", "finditer", "split"}
PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts"}
LIST_DIR_EXT = {".pat", ".patterns"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

_JS_LIT = re.compile(
    r"(?:^|[=(,:!&|?{};\[]|\breturn\b|\btypeof\b)\s*"
    r"/((?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/([dgimsuvy]*)")
_JS_NEW = re.compile(r"new\s+RegExp\(\s*([\"'`])((?:\\.|(?!\1).)*)\1")


@dataclass
class Extraction:
    patterns: list = field(default_factory=list)
    dynamic_skipped: int = 0
    errors: list = field(default_factory=list)


def kind_of(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in PY_EXT:
        return "py"
    if ext in JS_EXT:
        return "js"
    return "list"


def collect_files(paths) -> tuple:
    """(파일 목록, 존재하지 않는 경로 목록)."""
    files: list = []
    missing: list = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            missing.append(str(raw))
        elif p.is_file():
            files.append(p)
        else:
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for n in sorted(names):
                    fp = Path(root) / n
                    ext = fp.suffix.lower()
                    if ext in PY_EXT or ext in JS_EXT or ext in LIST_DIR_EXT:
                        files.append(fp)
    return files, missing


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _extract_py(path: Path, ex: Extraction) -> None:
    try:
        tree = ast.parse(_read(path), filename=str(path))
    except SyntaxError as e:
        ex.errors.append(f"{path.as_posix()}: 파이썬 구문 오류로 건너뜀 ({e.msg}, {e.lineno}행)")
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and f.attr in RE_FUNCS
                and isinstance(f.value, ast.Name) and f.value.id == "re"):
            continue
        arg = node.args[0] if node.args else None
        if arg is None:
            for kw in node.keywords:
                if kw.arg == "pattern":
                    arg = kw.value
        if arg is None:
            continue
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            ex.patterns.append(PatternRef(path.as_posix(), node.lineno, arg.value, "py"))
        else:
            ex.dynamic_skipped += 1


def _js_unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: m.group(1) if m.group(1) in "\\\"'`" else m.group(0), s)


def _extract_js(path: Path, ex: Extraction) -> None:
    for no, line in enumerate(_read(path).splitlines(), 1):
        for m in _JS_LIT.finditer(line):
            ex.patterns.append(PatternRef(path.as_posix(), no, m.group(1), "js"))
        for m in _JS_NEW.finditer(line):
            ex.patterns.append(PatternRef(path.as_posix(), no, _js_unescape(m.group(2)), "js"))


def _extract_list(path: Path, ex: Extraction) -> None:
    for no, line in enumerate(_read(path).splitlines(), 1):
        s = line.rstrip("\r\n")
        if not s.strip() or s.lstrip().startswith("#"):
            continue
        ex.patterns.append(PatternRef(path.as_posix(), no, s, "list"))


def extract_file(path: Path) -> Extraction:
    ex = Extraction()
    kind = kind_of(path)
    try:
        if kind == "py":
            _extract_py(path, ex)
        elif kind == "js":
            _extract_js(path, ex)
        else:
            _extract_list(path, ex)
    except OSError as e:
        ex.errors.append(f"{path.as_posix()}: 읽기 실패 ({e})")
    ex.patterns.sort(key=lambda r: (r.file, r.line))
    return ex
