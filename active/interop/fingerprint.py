"""Fingerprint artefact builder for ``pack-interop-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.interop import PACK_ID, source


def run_fingerprint(program_dir: Path) -> dict:
    """Fingerprint cross-chain & L2 interop markers in *program_dir*."""
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    contracts = source.parse_program(sources)
    joined = "\n".join(sf.text for sf in sources)

    protocols: list[str] = []
    if source.LZ_MARKER_RE.search(joined):
        protocols.append("layerzero-v2")
    if source.WORMHOLE_MARKER_RE.search(joined):
        protocols.append("wormhole")
    if source.CCIP_MARKER_RE.search(joined):
        protocols.append("chainlink-ccip")
    if source.ARBSYS_MARKER_RE.search(joined):
        protocols.append("arbitrum-arbsys")

    functions = [
        {
            "name": fn.name,
            "contract": fn.contract,
            "file": fn.file,
            "line": fn.line,
        }
        for c in contracts
        for fn in c.functions
        if fn.kind == "function"
    ]

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "protocolsDetected": protocols,
        "isInterop": bool(protocols),
        "fileCount": len(sources),
        "contractCount": len(contracts),
        "contracts": [c.name for c in contracts],
        "functionCount": len(functions),
        "functions": functions,
        "notes": "" if protocols else "No cross-chain/L2 interop markers detected.",
    }
