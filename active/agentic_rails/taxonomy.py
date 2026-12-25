"""Vulnerability taxonomy for ``pack-agentic-rails-v1`` (BASANOS-103)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One agentic-rails vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "erc8004-uri-domain-proof",
        "ERC-8004 agent registry missing owner auth or URI/domain integrity proof",
        "high",
        "An ERC-8004 agent registry registers or updates agentURI/agentDomain "
        "without verifying agentId ownership or binding a cryptographic domain "
        "proof / content hash.",
    ),
    Category(
        "x402-settlement-replay",
        "x402 HTTP payment settlement replay, deadline, TOCTOU, or allowance race",
        "high",
        "An x402 payment settlement contract or middleware skips nonce "
        "consumption, omits a validBefore deadline, fulfills before settlement "
        "completes, or grants an unlimited token allowance.",
    ),
    Category(
        "mcp-tool-poisoning",
        "MCP server tool-poisoning or dynamic untrusted tool description",
        "high",
        "An MCP server tool manifest or registration embeds prompt-injection "
        "directives, hidden Unicode characters, or dynamically interpolates "
        "untrusted remote content into tool descriptions.",
    ),
    Category(
        "mcp-unbounded-output",
        "MCP server unbounded tool-output / context exhaustion",
        "medium",
        "An MCP tool handler reads files, URLs, subprocess output, or database "
        "rows and returns the result without capping or spilling output size.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic test / PoC failure",
        "high",
        "A Foundry or pytest PoC run failed with an assertion or revert.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
