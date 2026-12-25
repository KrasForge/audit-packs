"""Fingerprint artefact builder for ``pack-supply-chain-hooks-v2``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.supply_chain_hooks import PACK_ID, source
from audit_packs.supply_chain_hooks.checks._common import clear_cache, hook_units_for
from audit_packs.supply_chain_hooks.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    units = hook_units_for(ctx)
    clear_cache(ctx)

    ecosystems = sorted({u.ecosystem for u in units})

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "ecosystemsDetected": ecosystems,
        "isSupplyChainTarget": bool(units),
        "fileCount": len(sources),
        "hookCount": len(units),
        "hooks": [
            {"id": u.unit_id, "ecosystem": u.ecosystem, "file": u.file, "line": u.line}
            for u in units
        ],
        "notes": "" if units else "No Rust build.rs/proc-macro, Python setup.py, or npm lifecycle hooks detected.",
    }
