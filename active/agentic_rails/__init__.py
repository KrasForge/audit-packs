"""Agentic Rails Security Pack (``pack-agentic-rails-v1``, BASANOS-103).

Covers high-signal 2026 autonomous-agent payment, identity, and tool rails:
- ``ERC-8004`` agent registry URI/domain proof and update ownership checks
- ``x402`` HTTP 402 payment settlement nonce replay, deadline, TOCTOU, & allowance races
- MCP server tool-poisoning (hidden directives, invisible Unicode, dynamic rug-pull)
- MCP server unbounded tool-output / context-window exhaustion DoS
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-agentic-rails-v1"
PACK_NAME = "agentic_rails"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
