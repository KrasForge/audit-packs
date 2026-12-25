"""Vulnerability taxonomy for ``pack-eip7702-hooks-v1`` (BASANOS-103)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One EIP-7702 / Uniswap v4 / EIP-1153 vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "eip7702-eoa-assumption",
        "EIP-7702 broken tx.origin == msg.sender EOA invariant",
        "high",
        "Using tx.origin == msg.sender to block contracts, flash loans, or "
        "reentrancy is bypassed by EIP-7702 delegated EOAs.",
    ),
    Category(
        "eip7702-extcodesize-assumption",
        "EIP-7702 broken extcodesize == 0 / code.length == 0 EOA check",
        "high",
        "Gating security on extcodesize == 0 or code.length == 0 fails under "
        "EIP-7702 because delegated EOAs carry a 23-byte 0xef0100 designator "
        "and can toggle delegation across transactions.",
    ),
    Category(
        "eip7702-reinit-replay",
        "EIP-7702 delegated-wallet front-run initialize or sweeper signature replay",
        "high",
        "A delegated-EOA wallet exposes initialize() without self-call "
        "(msg.sender == address(this)) protection or executes signed calls "
        "without binding both nonce and block.chainid / EIP-712 domain.",
    ),
    Category(
        "uniswap-v4-hook-auth",
        "Uniswap v4 hook callback or unlockCallback missing PoolManager auth",
        "high",
        "An external/public Uniswap v4 hook callback or unlockCallback does "
        "not enforce msg.sender == address(poolManager) / onlyPoolManager.",
    ),
    Category(
        "eip1153-transient-lifecycle",
        "EIP-1153 transient storage (TSTORE/TLOAD) dirty lock lifecycle",
        "high",
        "A transient storage slot is written via TSTORE or `transient` state "
        "without being cleared back to zero on exit, leaking lock or context "
        "state across intra-transaction calls.",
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
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
