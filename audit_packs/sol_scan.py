"""Comment/string-aware source scanning helpers for 2026 security packs.

Provides lightweight, deterministic parsing over Solidity (``.sol``) as well as
TypeScript/JavaScript/Python/JSON sources so pack detectors reason over real
code rather than matching comments or string literals.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".venv", "venv", "node_modules", "lib", "out", "artifacts",
    "cache", "coverage", "broadcast", "target", "dist", "build", "__pycache__",
})
SKIP_PATH_SEGMENTS: frozenset[str] = frozenset({
    "test", "tests", "mock", "mocks", "script", "scripts", "fixtures",
})


@dataclass(frozen=True)
class SourceFile:
    """One loaded source file with its program-relative POSIX path."""

    path: str
    text: str

    @property
    def suffix(self) -> str:
        return Path(self.path).suffix.lower()

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


def load_files(
    program_dir: Path,
    *,
    suffixes: Iterable[str],
    include_tests: bool = False,
) -> list[SourceFile]:
    """Load in-scope source files matching *suffixes* under *program_dir*."""
    root = Path(program_dir).resolve()
    allowed = {s.lower() for s in suffixes}
    out: list[SourceFile] = []
    if not root.is_dir():
        return out

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in SKIP_DIRS
            and (include_tests or d.lower() not in SKIP_PATH_SEGMENTS)
        )
        for name in sorted(filenames):
            if Path(name).suffix.lower() in allowed:
                candidates.append(Path(dirpath) / name)

    for path in sorted(candidates):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.append(SourceFile(path=rel, text=text))
    return out


def _blank_run(buf: list[str], lo: int, hi: int) -> None:
    for idx in range(lo, hi):
        if buf[idx] != "\n":
            buf[idx] = " "


def blank_c_like(src: str, *, blank_strings: bool = True) -> str:
    """Replace ``//``, ``/* ... */`` comments (and optionally strings) with spaces.

    Preserves string length and exact newline offsets so 1-indexed line numbers
    map directly back to *src*.
    """
    buf = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            _blank_run(buf, i, j)
            i = j
            continue
        if two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            _blank_run(buf, i, j)
            i = j
            continue
        ch = src[i]
        if ch in ('"', "'", "`"):
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == ch:
                    j += 1
                    break
                if src[j] == "\n" and ch != "`":
                    break
                j += 1
            if blank_strings:
                _blank_run(buf, i, min(j, n))
            i = min(j, n)
            continue
        i += 1
    return "".join(buf)


def blank_python_comments(src: str, *, blank_strings: bool = False) -> str:
    """Blank ``#`` comments (and optionally strings) in Python source."""
    buf = list(src)
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch == "#":
            j = src.find("\n", i)
            j = n if j < 0 else j
            _blank_run(buf, i, j)
            i = j
            continue
        if ch in ('"', "'"):
            triple = src[i:i + 3] == ch * 3
            delim = ch * 3 if triple else ch
            j = i + len(delim)
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j:j + len(delim)] == delim:
                    j += len(delim)
                    break
                if not triple and src[j] == "\n":
                    break
                j += 1
            if blank_strings:
                _blank_run(buf, i, min(j, n))
            i = min(j, n)
            continue
        i += 1
    return "".join(buf)


def match_brace(code: str, open_idx: int) -> int:
    """Return index just past the ``}`` matching ``{`` at *open_idx*."""
    depth = 0
    for idx in range(open_idx, len(code)):
        ch = code[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx + 1
    return len(code)


def line_of(text: str, offset: int) -> int:
    """1-indexed line number for byte/char *offset* in *text*."""
    return text.count("\n", 0, max(0, offset)) + 1


@dataclass(frozen=True)
class SolFunction:
    """A parsed Solidity function/constructor/fallback/receive/modifier block."""

    contract: str
    bases: tuple[str, ...]
    name: str
    kind: str  # "function" | "constructor" | "fallback" | "receive" | "modifier"
    params: str
    header: str      # visibility/mutability/modifiers between `)` and `{`
    body: str        # comment+string-blanked body inside `{ ... }`
    raw_body: str    # verbatim body inside `{ ... }`
    file: str
    line: int
    contract_body: str  # comment+string-blanked body of enclosing contract

    @property
    def qualified(self) -> str:
        return f"{self.contract}.{self.name}" if self.contract else self.name

    @property
    def is_external_or_public(self) -> bool:
        if self.kind in ("fallback", "receive"):
            return True
        if self.kind != "function":
            return False
        if re.search(r"\b(?:internal|private)\b", self.header):
            return False
        return bool(re.search(r"\b(?:external|public)\b", self.header))

    def param_names(self) -> list[str]:
        names: list[str] = []
        for raw_param in self.params.split(","):
            tokens = re.findall(r"[A-Za-z_]\w*", raw_param)
            if len(tokens) >= 2:
                names.append(tokens[-1])
        return names


@dataclass(frozen=True)
class SolContract:
    """A parsed Solidity contract/interface/library."""

    kind: str  # "contract" | "abstract contract" | "interface" | "library"
    name: str
    bases: tuple[str, ...]
    body: str
    raw_body: str
    file: str
    line: int
    functions: tuple[SolFunction, ...]


_CONTRACT_RE = re.compile(
    r"\b(?P<kind>(?:abstract\s+)?contract|interface|library)\s+"
    r"(?P<name>[A-Za-z_]\w*)"
    r"(?:\s+is\s+(?P<bases>[^{]+?))?\s*\{",
    re.DOTALL,
)

_FN_RE = re.compile(
    r"\b(?P<kind>function|constructor|fallback|receive|modifier)\b"
    r"(?:\s+(?P<name>[A-Za-z_]\w*))?"
    r"\s*\((?P<params>[^)]*)\)"
    r"(?P<header>[^{;]*)"
    r"(?P<term>[{;])",
    re.DOTALL,
)


def parse_solidity(path: str, text: str) -> list[SolContract]:
    """Parse contracts and their function bodies from Solidity source *text*."""
    code = blank_c_like(text, blank_strings=True)
    contracts: list[SolContract] = []
    pos = 0
    for m in _CONTRACT_RE.finditer(code):
        if m.start() < pos:
            continue
        open_brace = m.end() - 1
        close_brace = match_brace(code, open_brace)
        pos = close_brace

        kind = " ".join(m.group("kind").split())
        name = m.group("name")
        raw_bases = m.group("bases") or ""
        bases = tuple(
            re.sub(r"\(.*\)", "", b).strip()
            for b in raw_bases.split(",")
            if b.strip()
        )
        c_body = code[open_brace + 1:close_brace - 1]
        c_raw = text[open_brace + 1:close_brace - 1]
        c_line = line_of(text, m.start())

        fns: list[SolFunction] = []
        fpos = 0
        for fm in _FN_RE.finditer(c_body):
            if fm.start() < fpos:
                continue
            if fm.group("term") != "{":
                fpos = fm.end()
                continue
            f_open = fm.end() - 1
            f_close = match_brace(c_body, f_open)
            fpos = f_close
            f_kind = fm.group("kind")
            f_name = fm.group("name") or f_kind
            abs_offset = open_brace + 1 + fm.start()
            fns.append(SolFunction(
                contract=name,
                bases=bases,
                name=f_name,
                kind=f_kind,
                params=fm.group("params").strip(),
                header=fm.group("header").strip(),
                body=c_body[f_open + 1:f_close - 1],
                raw_body=c_raw[f_open + 1:f_close - 1],
                file=path,
                line=line_of(text, abs_offset),
                contract_body=c_body,
            ))

        contracts.append(SolContract(
            kind=kind,
            name=name,
            bases=bases,
            body=c_body,
            raw_body=c_raw,
            file=path,
            line=c_line,
            functions=tuple(fns),
        ))
    return contracts
