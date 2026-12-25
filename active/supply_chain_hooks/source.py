"""Polyglot package source loader for ``pack-supply-chain-hooks-v2``.

Unlike general contract loaders, this loader intentionally traverses ``scripts/``
directories so npm ``postinstall`` / ``preinstall`` helper scripts are scanned.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from audit_packs.sol_scan import SKIP_DIRS, SourceFile

SUFFIXES: tuple[str, ...] = (".rs", ".py", ".json", ".js", ".mjs", ".cjs", ".ts", ".sh", ".toml")
_SKIP_TEST_ONLY = frozenset({"test", "tests", "mock", "mocks", "fixtures"})

RUST_HOOK_MARKER_RE = re.compile(
    r"\b(?:proc_macro|proc-macro\s*=\s*true|cargo:rerun-if-changed|OUT_DIR)\b"
)
PYTHON_HOOK_MARKER_RE = re.compile(r"\b(?:setuptools|distutils|cmdclass|setup\s*\()")
NPM_HOOK_MARKER_RE = re.compile(
    r'"(?:preinstall|install|postinstall|prepare|prepublish|prepublishOnly)"\s*:'
)


def load_program(program_dir: Path) -> list[SourceFile]:
    root = Path(program_dir).resolve()
    allowed = {s.lower() for s in SUFFIXES}
    out: list[SourceFile] = []
    if not root.is_dir():
        return out

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and d.lower() not in _SKIP_TEST_ONLY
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
