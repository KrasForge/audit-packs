"""Vulnerability taxonomy for ``pack-mcp-agentic-rails-v2`` (BASANOS-230)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One MCP/agentic rails v2 vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "mcp-spill-injection-leak",
        "MCP > 2 KiB spill omission, poisoned tool manifest, or unwrapped prompt-injection leak",
        "high",
        "An MCP server emits poisoned/dynamic tool descriptions or returns external "
        "data exceeding the 2 KiB (2048-byte) spill ceiling or lacking an untrusted-code "
        "prompt-injection envelope.",
    ),
    Category(
        "mcp-llm03-confused-deputy",
        "OWASP LLM03 confused-deputy / excessive-agency tool execution",
        "high",
        "An MCP or agent tool executes privileged shell/code/admin/DB mutations or uses "
        "ambient credentials on LLM-supplied parameters without scope/capability authorization.",
    ),
    Category(
        "mcp-ssrf-unrestricted-fetch",
        "MCP tool unrestricted SSRF on caller-controlled URL",
        "high",
        "An MCP tool fetches a caller-supplied URL without host allowlisting or "
        "private/link-local/IMDS IP validation.",
    ),
    Category(
        "mcp-path-traversal",
        "MCP tool filesystem path traversal without root containment",
        "high",
        "An MCP tool accesses a caller-supplied filesystem path without canonical "
        "resolve()/realpath() containment under an allowed root directory.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic test / PoC failure",
        "high",
        "A pytest or Foundry PoC run failed with an assertion or revert.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
