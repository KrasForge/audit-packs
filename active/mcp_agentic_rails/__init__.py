"""MCP & Agentic Rails Security Pack v2 (``pack-mcp-agentic-rails-v2``, BASANOS-230).

Upgrades ``pack-agentic-rails-v1`` for multi-substrate MCP and LLM agent
surfaces:
- MCP ``> 2 KiB`` output spill omissions, oversized caps, and indirect
  prompt-injection / poisoned-description leaks
- OWASP ``LLM03`` Excessive Agency / confused-deputy tool calls
- Unrestricted SSRF in agent/MCP HTTP fetch tools
- Path traversal in agent/MCP filesystem tools
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-mcp-agentic-rails-v2"
PACK_NAME = "mcp_agentic_rails"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
