"""Fingerprint artefact builder for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.eip7702_hooks import PACK_ID, source


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    contracts = source.parse_program(sources)
    joined = "\n".join(sf.text for sf in sources)

    surfaces: list[str] = []
    if source.EIP7702_MARKER_RE.search(joined):
        surfaces.append("eip-7702")
    if source.V4_HOOK_MARKER_RE.search(joined):
        surfaces.append("uniswap-v4-hooks")
    if source.EIP1153_MARKER_RE.search(joined):
        surfaces.append("eip-1153-transient")

    functions = [
        {"name": fn.name, "contract": fn.contract, "file": fn.file, "line": fn.line}
        for c in contracts
        for fn in c.functions
        if fn.kind in ("function", "modifier")
    ]

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "surfacesDetected": surfaces,
        "isEip7702Hooks": bool(surfaces),
        "fileCount": len(sources),
        "contractCount": len(contracts),
        "contracts": [c.name for c in contracts],
        "functionCount": len(functions),
        "functions": functions,
        "notes": "" if surfaces else "No EIP-7702, Uniswap v4 hook, or EIP-1153 markers detected.",
    }
