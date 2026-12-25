"""Artefact templates and output scaffolding for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

PACK_DIR = "multitenant_rls_authz"

ARTEFACTS = (
    "fingerprint.json",
    "findings.json",
    "datalog-check.json",
    "threat-model.json",
    "exploit-prep.json",
)


def templates_root() -> Path:
    ref = resources.files("audit_packs.multitenant_rls_authz") / "templates"
    return Path(str(ref))


def init_multitenant_rls_authz_output(output_dir: Path, *, force: bool = False) -> Path:
    pack_out = (output_dir / PACK_DIR).resolve()
    pack_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()

    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = pack_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)

    return pack_out
