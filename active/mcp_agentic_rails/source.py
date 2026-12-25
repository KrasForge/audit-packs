"""Multi-language source loader and MCP markers for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SourceFile, load_files

SUFFIXES: tuple[str, ...] = (".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".sol")

MCP_MARKER_RE = re.compile(
    r"@\s*\w*mcp\w*\.tool\b"
    r"|\b(?:FastMCP|McpServer|ListToolsRequestSchema|CallToolRequestSchema|"
    r"mcpServers|registerTool|inputSchema|call_tool|handle_tool_call)\b"
    r"|\bserver\.tool\s*\("
    r"|\btools/list\b"
    r"|\btool_registry\b",
)


def load_program(program_dir: Path) -> list[SourceFile]:
    return load_files(program_dir, suffixes=SUFFIXES)
