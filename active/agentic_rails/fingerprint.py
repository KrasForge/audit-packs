"""Fingerprint artefact builder for ``pack-agentic-rails-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.agentic_rails import PACK_ID, source


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    contracts = source.parse_solidity_program(sources)
    joined = "\n".join(sf.text for sf in sources)

    rails: list[str] = []
    if source.ERC8004_MARKER_RE.search(joined):
        rails.append("erc-8004")
    if source.X402_MARKER_RE.search(joined):
        rails.append("x402")
    if source.MCP_MARKER_RE.search(joined):
        rails.append("mcp-server")

    functions = [
        {"name": fn.name, "contract": fn.contract, "file": fn.file, "line": fn.line}
        for c in contracts
        for fn in c.functions
        if fn.kind == "function"
    ]

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "railsDetected": rails,
        "isAgenticRails": bool(rails),
        "fileCount": len(sources),
        "contractCount": len(contracts),
        "contracts": [c.name for c in contracts],
        "functionCount": len(functions),
        "functions": functions,
        "notes": "" if rails else "No ERC-8004, x402, or MCP server markers detected.",
    }
