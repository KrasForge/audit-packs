"""Vulnerability taxonomy for ``pack-interop-v1`` (BASANOS-103)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One cross-chain / L2 interoperability vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "lz-compose-auth",
        "LayerZero V2 lzCompose missing endpoint or OApp sender authorization",
        "high",
        "An lzCompose callback fails to validate msg.sender == endpoint and/or "
        "that _from matches the expected trusted OApp, letting any arbitrary "
        "contract inject composed messages via EndpointV2.sendCompose.",
    ),
    Category(
        "lz-ordered-queue-grief",
        "LayerZero V2 ordered-channel revert griefing (head-of-line DoS)",
        "high",
        "An ordered LayerZero V2 _lzReceive handler performs an unguarded "
        "external call or transfer without try/catch or pull-claim fallback, "
        "allowing one reverting message to stall all subsequent nonces.",
    ),
    Category(
        "wormhole-decimal-dust",
        "Wormhole decimal dust truncation and accounting mismatch",
        "medium",
        "A Wormhole Token Bridge or NTT integration transfers or accounts for "
        "ERC-20 amounts without normalizing >8-decimal dust prior to custody "
        "or accounting, trapping dust or desynchronizing bridged supply.",
    ),
    Category(
        "ccip-receive-validation",
        "Chainlink CCIP receiver missing router, source-chain, or sender validation",
        "high",
        "A ccipReceive / _ccipReceive handler does not validate the CCIP "
        "router caller, message.sourceChainSelector, and decoded message.sender "
        "against an allowlist.",
    ),
    Category(
        "arbsys-l2-assumptions",
        "Arbitrum ArbSys L2 block number or sequencer uptime assumption error",
        "medium",
        "An Arbitrum L2 contract uses L1 block.number instead of "
        "ArbSys(address(100)).arbBlockNumber() for L2 block math, or consumes "
        "Chainlink prices without checking the L2 sequencer uptime feed and "
        "post-outage grace period.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic test / Foundry PoC failure",
        "high",
        "A Foundry test or dynamic replay failed with a revert or assertion.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    """Return the category for *category_id*, raising KeyError if unknown."""
    return CATEGORIES[category_id]


def ids() -> list[str]:
    """All registered category ids, in taxonomy order."""
    return [c.id for c in _CATEGORIES]
