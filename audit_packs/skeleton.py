"""Signature-level source skeletonizer for non-EVM ecosystem packs (AUDIT-209).

Produces a compact, source-shaped view of the contracts/circuits in a target
repository: declarations (structs, enums, traits, modules, templates, signals)
and function/template signatures with doc comments preserved verbatim, while
member bodies are elided to ``{ /* N lines */ }`` (or ``{ /* … */ }`` for
single-line bodies; Circom templates keep their ``signal`` and
``component main`` interface lines with an indented ``/* N more lines */``
marker).

Output format — both the structured JSON payload (``files``, ``totals``,
``skeleton``) and the rendered ``skeleton.md`` — maintains exact parity with
:mod:`audit_core.phases.p1_fingerprinting.skeleton` and
:func:`audit_core.render.render`.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from pathlib import Path

# Directories that are almost always out-of-scope noise for a review.
_SKIP_DIRS = {
    "node_modules", "lib", "out", "artifacts", "cache", ".git", "coverage",
    "typechain", "typechain-types", "broadcast", "target",
}
_SKIP_HINTS = ("/test/", "/tests/", "/script/", "/scripts/", "/mock/", "/mocks/")

# Member keywords that introduce a brace-delimited body we want to elide.
# ``member=None`` (FunC) means "no keyword — every top-level brace block is one".
_MEMBER_SOL = re.compile(r"\b(function|constructor|modifier|fallback|receive)\b")
_MEMBER_RS = re.compile(r"\bfn\b")
_MEMBER_MOVE = re.compile(r"\bfun\b")
_MEMBER_TACT = re.compile(r"\b(fun|init|receive|bounced)\b")
_MEMBER_CIRCOM = re.compile(r"\b(template|function)\b")

# Declarations re-emitted from inside an elided Circom template body:
# the signal interface, and the `component main` instantiation that names
# the entry template and its public inputs.
_KEEP_CIRCOM = re.compile(r"\bsignal\b|\bcomponent\s+main\b")

# Top-level declaration names surfaced in the per-file summary.
_DECL_SOL = re.compile(r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)")
_DECL_RS = re.compile(r"\b(?:struct|enum|trait|mod)\s+(\w+)")
_DECL_MOVE = re.compile(r"\bmodule\s+(?:\w+::)?(\w+)")
_DECL_TACT = re.compile(r"\b(?:contract|trait|struct|message)\s+(\w+)")
_DECL_CIRCOM = re.compile(r"\b(?:template|function)\s+(\w+)")
_DECL_NONE = re.compile(r"(?!x)x")

# Exact shapes an elided body renders as, for the per-file ``functions`` count.
_ELIDED_RE = re.compile(
    r"\{ /\* (?:\d+ lines|…) \*/ \}"
    r"|^[ \t]*/\* (?:\d+ more lines|…) \*/$",
    re.MULTILINE,
)


class _Lang:
    __slots__ = (
        "member", "decl", "squote_string", "comment_style",
        "nested_block_comments", "keep",
    )

    def __init__(
        self,
        member: re.Pattern[str] | None,
        decl: re.Pattern[str],
        squote_string: bool,
        comment_style: str = "c",
        nested_block_comments: bool = False,
        keep: re.Pattern[str] | None = None,
    ) -> None:
        self.member = member
        self.decl = decl
        self.squote_string = squote_string
        self.comment_style = comment_style
        self.nested_block_comments = nested_block_comments
        self.keep = keep


_LANGS: dict[str, _Lang] = {
    ".sol": _Lang(_MEMBER_SOL, _DECL_SOL, True),
    ".rs": _Lang(_MEMBER_RS, _DECL_RS, False, nested_block_comments=True),
    ".cairo": _Lang(_MEMBER_RS, _DECL_RS, True, nested_block_comments=True),
    ".move": _Lang(_MEMBER_MOVE, _DECL_MOVE, False, nested_block_comments=True),
    ".sw": _Lang(_MEMBER_RS, _DECL_RS, False, nested_block_comments=True),
    ".ak": _Lang(_MEMBER_RS, _DECL_RS, False),
    ".tact": _Lang(_MEMBER_TACT, _DECL_TACT, False),
    ".circom": _Lang(_MEMBER_CIRCOM, _DECL_CIRCOM, False, keep=_KEEP_CIRCOM),
    ".fc": _Lang(None, _DECL_NONE, False, "func"),
    ".func": _Lang(None, _DECL_NONE, False, "func"),
}

#: Source file suffixes owned by each ecosystem pack.
PACK_SUFFIXES: dict[str, tuple[str, ...]] = {
    "solana": (".rs",),
    "cairo": (".cairo",),
    "move": (".move",),
    "circom": (".circom",),
    "cosmwasm": (".rs",),
    "soroban": (".rs",),
    "stylus": (".rs",),
    "rust_wasm": (".rs",),
    "interop": (".sol",),
    "eip7702_hooks": (".sol",),
    "agentic_rails": (".sol",),
    "memory_concurrency": (".rs",),
    "mcp_agentic_rails": (".sol",),
    "multitenant_rls_authz": (".rs",),
    "k8s_cilium_zero_trust": (".rs",),
    "supply_chain_hooks": (".rs",),
    "agentic_intrusion": (".rs",),
    "ton": (".fc", ".func", ".tact"),
    "sway": (".sw",),
    "ink": (".rs",),
    "cardano": (".ak",),
}


def _blank_run(out: list[str], lo: int, hi: int) -> None:
    """Blank ``out[lo:hi]`` to spaces, preserving newlines."""
    for k in range(lo, hi):
        if out[k] != "\n":
            out[k] = " "


def _blank_noncode(
    src: str,
    squote_string: bool = True,
    comment_style: str = "c",
    nested_block_comments: bool = False,
) -> str:
    """Return *src* with string-literal and comment content replaced by spaces
    (same length, newlines preserved), so brace/keyword scanning sees only code."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if comment_style == "func":
            if two == ";;":
                j = src.find("\n", i)
                j = n if j < 0 else j
                _blank_run(out, i, j)
                i = j
                continue
            if two == "{-":
                depth, j = 0, i
                while j < n:
                    t = src[j:j + 2]
                    if t == "{-":
                        depth += 1
                        j += 2
                    elif t == "-}":
                        depth -= 1
                        j += 2
                        if depth == 0:
                            break
                    else:
                        j += 1
                _blank_run(out, i, min(j, n))
                i = j
                continue
        else:
            if two == "//":
                j = src.find("\n", i)
                j = n if j < 0 else j
                _blank_run(out, i, j)
                i = j
                continue
            if two == "/*":
                if nested_block_comments:
                    depth, j = 0, i
                    while j < n:
                        t = src[j:j + 2]
                        if t == "/*":
                            depth += 1
                            j += 2
                        elif t == "*/":
                            depth -= 1
                            j += 2
                            if depth == 0:
                                break
                        else:
                            j += 1
                    j = min(j, n)
                else:
                    j = src.find("*/", i + 2)
                    j = n if j < 0 else j + 2
                _blank_run(out, i, j)
                i = j
                continue
        c = src[i]
        if c == '"' or (c == "'" and squote_string):
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\":
                    out[i] = " "
                    if i + 1 < n and src[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == c:
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def _match_brace(code: str, open_idx: int) -> int:
    """Index just past the '}' matching the '{' at *open_idx* in blanked *code*."""
    depth = 0
    for i in range(open_idx, len(code)):
        ch = code[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def _body_brace(code: str, start: int) -> int:
    """Index of the depth-0 ``{`` opening a member body after *start*, or ``-1``."""
    depth = 0
    for i in range(start, len(code)):
        ch = code[i]
        if ch == "(" or ch == "[":
            depth += 1
        elif ch == ")" or ch == "]":
            depth -= 1
            if depth < 0:
                break
        elif depth == 0:
            if ch == "{":
                return i
            if ch == ";":
                return -1
    return -1


def _blank_for(src: str, lang: _Lang) -> str:
    return _blank_noncode(
        src, lang.squote_string, lang.comment_style, lang.nested_block_comments,
    )


def _kept_lines(
    src: str,
    code: str,
    open_idx: int,
    close_idx: int,
    keep: re.Pattern[str] | None,
) -> list[str]:
    """Lines inside an elided body span that *keep* preserves verbatim."""
    if keep is None:
        return []
    original = src[open_idx:close_idx].splitlines()
    blanked = code[open_idx:close_idx].splitlines()
    return [
        line.rstrip()
        for line, scan in zip(original, blanked, strict=False)
        if keep.search(scan)
    ]


def _skeletonize(src: str, lang: _Lang, code: str | None = None) -> str:
    """Return *src* with every member body elided to ``{ /* N lines */ }``."""
    if code is None:
        code = _blank_for(src, lang)
    spans: list[tuple[int, int]] = []
    if lang.member is None:
        i, n = 0, len(code)
        while i < n:
            if code[i] == "{":
                close = _match_brace(code, i)
                spans.append((i, close))
                i = close
                continue
            i += 1
    else:
        pos = 0
        for m in lang.member.finditer(code):
            if m.start() < pos:
                continue
            brace = _body_brace(code, m.end())
            if brace == -1:
                continue
            close = _match_brace(code, brace)
            spans.append((brace, close))
            pos = close

    if not spans:
        return src
    out: list[str] = []
    last = 0
    for open_idx, close_idx in spans:
        out.append(src[last:open_idx])
        n_lines = max(0, src[open_idx:close_idx].count("\n") - 1)
        kept = _kept_lines(src, code, open_idx, close_idx, lang.keep)
        if kept:
            body = "\n".join(kept)
            rest = max(0, n_lines - len(kept))
            tail = f"/* {rest} more lines */" if rest else "/* … */"
            indent = kept[0][:len(kept[0]) - len(kept[0].lstrip())]
            out.append("{\n" + body + f"\n{indent}{tail}\n}}")
        else:
            out.append(f"{{ /* {n_lines} lines */ }}" if n_lines else "{ /* … */ }")
        last = close_idx
    out.append(src[last:])
    text = "".join(out)
    return re.sub(r"\n[ \t]*\n[ \t]*\n+", "\n\n", text)


def skeletonize(src: str, suffix: str = ".rs") -> str:
    """Skeletonize *src* for the language implied by file *suffix*.

    Unknown suffixes pass through unchanged.
    """
    lang = _LANGS.get(suffix.lower())
    return src if lang is None else _skeletonize(src, lang)


def _explicitly_in_scope(rel_posix: str, scope: dict | None) -> bool:
    if not isinstance(scope, dict):
        return False
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
    return any(rel_posix.startswith(s) for s in in_scope)


def _scope_reaches_into(rel_dir: str, scope: dict | None) -> bool:
    if not isinstance(scope, dict):
        return False
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
    return any(s.startswith(rel_dir) for s in in_scope)


def _in_scope(path: Path, scope: dict | None) -> bool:
    rel_posix = path.as_posix()
    if _explicitly_in_scope(rel_posix, scope):
        return not any(
            rel_posix.startswith(s)
            for s in (scope.get("outOfScope") or [])  # type: ignore[union-attr]
            if isinstance(s, str)
        )
    parts = {p.lower() for p in path.parts}
    if parts & _SKIP_DIRS:
        return False
    posix = "/" + rel_posix.lstrip("/").lower() + "/"
    if any(h in posix for h in _SKIP_HINTS):
        return False
    if isinstance(scope, dict):
        in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
        out_scope = [s for s in (scope.get("outOfScope") or []) if isinstance(s, str)]
        if in_scope and not any(rel_posix.startswith(s) for s in in_scope):
            return False
        if any(rel_posix.startswith(s) for s in out_scope):
            return False
    return True


def _declarations(src: str, lang: _Lang, code: str | None = None) -> list[str]:
    blanked = _blank_for(src, lang) if code is None else code
    return lang.decl.findall(blanked)


def run_skeleton(
    repo: Path,
    *,
    suffixes: Iterable[str] | None = None,
    scope: dict | None = None,
) -> dict:
    """Build the signature-level skeleton for in-scope brace-language files.

    When *suffixes* is supplied, only files matching those lowercase extensions
    are included (used by individual ecosystem packs).
    """
    repo = Path(repo).resolve()
    allowed = (
        {s.lower() for s in suffixes if s.lower() in _LANGS}
        if suffixes is not None
        else set(_LANGS)
    )
    files: list[dict] = []
    blocks: list[str] = []
    orig_lines = skel_lines = 0

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in _SKIP_DIRS
            or _scope_reaches_into(
                (Path(dirpath, d).relative_to(repo)).as_posix() + "/", scope,
            )
        ]
        for name in filenames:
            if Path(name).suffix.lower() in allowed:
                candidates.append(Path(dirpath) / name)
    candidates.sort()

    for path in candidates:
        rel = path.relative_to(repo)
        if not _in_scope(rel, scope):
            continue
        lang = _LANGS.get(path.suffix.lower())
        if lang is None:
            continue
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        code = _blank_for(src, lang)
        skel = _skeletonize(src, lang, code)
        o_lines = src.count("\n") + 1
        s_lines = skel.count("\n") + 1
        orig_lines += o_lines
        skel_lines += s_lines
        n_funcs = len(_ELIDED_RE.findall(skel))
        files.append({
            "path": rel.as_posix(),
            "contracts": _declarations(src, lang, code),
            "functions": n_funcs,
            "originalLines": o_lines,
            "skeletonLines": s_lines,
        })
        header = f"// ── {rel.as_posix()} "
        blocks.append(
            header + "─" * max(0, 60 - len(rel.as_posix())) + "\n" + skel.strip() + "\n"
        )

    reduction = round(100 * (1 - skel_lines / orig_lines), 1) if orig_lines else 0.0
    return {
        "files": files,
        "totals": {
            "files": len(files),
            "originalLines": orig_lines,
            "skeletonLines": skel_lines,
            "reductionPct": reduction,
        },
        "skeleton": "\n".join(blocks),
    }


def render_skeleton_md(data: dict) -> str:
    """Render skeleton payload to Markdown with exact ``audit-core`` parity."""
    t = data.get("totals", {}) if isinstance(data.get("totals"), dict) else {}
    header = (
        f"# Source skeleton: {t.get('files', 0)} file(s), "
        f"{t.get('skeletonLines', 0)}/{t.get('originalLines', 0)} lines "
        f"({t.get('reductionPct', 0)}% smaller)\n\n"
        "Signatures + NatSpec + declarations only; function/modifier bodies are\n"
        "elided as `{ /* N lines */ }`. Read the full body of a specific function\n"
        "from the real source only when you need it.\n\n```solidity\n"
    )
    rendered = header + str(data.get("skeleton", "")) + "\n```\n"
    try:
        from audit_core.redact import redact as _redact
    except ImportError:
        return rendered
    return _redact(rendered)


def _write_text(path: Path, text: str) -> None:
    try:
        from audit_core.artifact_io import write_text
    except ImportError:
        path.write_text(text, encoding="utf-8")
        return
    write_text(path, text)


def emit_pack_skeleton(
    target: Path,
    pack_out: Path,
    *,
    pack: str,
    scope: dict | None = None,
) -> tuple[dict, Path]:
    """Generate and write ``skeleton.json`` and ``skeleton.md`` under *pack_out*.

    Returns ``(data, skeleton_md_path)``.
    """
    suffixes = PACK_SUFFIXES.get(pack)
    data = run_skeleton(target, suffixes=suffixes, scope=scope)
    pack_out.mkdir(parents=True, exist_ok=True)
    sk_json = (pack_out / "skeleton.json").resolve()
    sk_md = sk_json.with_suffix(".md")
    _write_text(sk_json, json.dumps(data, indent=2))
    md = render_skeleton_md(data)
    _write_text(sk_md, md + "\n")
    return data, sk_md
