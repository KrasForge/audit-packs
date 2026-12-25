"""Cross-chain & L2 Interoperability Security Pack (``pack-interop-v1``, BASANOS-103).

Covers high-signal 2026 cross-chain messaging and rollup invariants:
- LayerZero V2 ``lzCompose`` endpoint & OApp sender authorization
- LayerZero V2 ordered-channel head-of-line revert griefing
- Wormhole Token Bridge / NTT decimal dust truncation & accounting drift
- Chainlink CCIP ``ccipReceive`` / ``_ccipReceive`` router, chain, & sender checks
- Arbitrum ``ArbSys`` L2 block number misuse & L2 sequencer uptime feed checks
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-interop-v1"
PACK_NAME = "interop"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
