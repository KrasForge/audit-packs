"""Fingerprint artefact builder for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.mcp_agentic_rails import PACK_ID, source
from audit_packs.mcp_agentic_rails.checks._common import clear_cache, mcp_handlers_for
from audit_packs.mcp_agentic_rails.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    handlers = mcp_handlers_for(ctx)
    clear_cache(ctx)
    joined = "\n".join(sf.text for sf in sources)

    has_mcp = bool(source.MCP_MARKER_RE.search(joined))
    rails = ["mcp-server-v2"] if has_mcp else []

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "railsDetected": rails,
        "isMcpAgenticRails": has_mcp,
        "fileCount": len(sources),
        "handlerCount": len(handlers),
        "handlers": [
            {"name": h.name, "lang": h.lang, "file": h.file, "line": h.line}
            for h in handlers
        ],
        "notes": "" if has_mcp else "No MCP server or agent tool registry markers detected.",
    }
