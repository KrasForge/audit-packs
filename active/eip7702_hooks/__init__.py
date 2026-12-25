"""EIP-7702 Delegated-EOA, Uniswap v4 Hooks, & EIP-1153 Pack (``pack-eip7702-hooks-v1``).

Covers high-signal 2026 Pectra / Uniswap v4 / transient-storage invariants:
- EIP-7702 ``tx.origin == msg.sender`` EOA invariant breaks
- EIP-7702 ``extcodesize == 0`` / ``code.length == 0`` EOA invariant breaks
- EIP-7702 delegated-wallet front-run ``initialize`` and signature sweeper/replay
- Uniswap v4 hook callback & ``unlockCallback`` PoolManager authorization
- EIP-1153 ``TSTORE``/``TLOAD`` dirty transient lock lifecycle bugs
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-eip7702-hooks-v1"
PACK_NAME = "eip7702_hooks"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
