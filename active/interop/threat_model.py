"""Phase 2 threat model for ``pack-interop-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.interop import PACK_ID
from audit_packs.interop.fingerprint import run_fingerprint
from audit_packs.interop.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "untrusted-oapp",
        "title": "Arbitrary OApp / Compose Caller",
        "trusted": False,
        "capability": "Invokes EndpointV2.sendCompose targeting any composer contract.",
    },
    {
        "id": "malicious-remote-sender",
        "title": "Unauthorized Source-Chain Sender",
        "trusted": False,
        "capability": "Sends CCIP or Wormhole messages from unallowlisted chains/addresses.",
    },
    {
        "id": "griefing-recipient",
        "title": "Reverting / Blacklisted Recipient",
        "trusted": False,
        "capability": "Forces reverts inside ordered _lzReceive to halt channel liveness.",
    },
    {
        "id": "sequencer-outage",
        "title": "L2 Sequencer Outage / Reorg Window",
        "trusted": False,
        "capability": "Delays oracle updates and skews L1 block.number vs L2 ArbSys block math.",
    },
)

_INVARIANTS = (
    {
        "id": "interop-inv-lz-compose",
        "statement": "Every lzCompose callback authenticates both msg.sender == endpoint and _from == trusted OApp.",
        "category": "lz-compose-auth",
    },
    {
        "id": "interop-inv-lz-ordered-liveness",
        "statement": "Ordered _lzReceive handlers never allow an untrusted recipient/call revert to wedge subsequent nonces.",
        "category": "lz-ordered-queue-grief",
    },
    {
        "id": "interop-inv-wormhole-dust",
        "statement": "Wormhole transfers remove >8-decimal dust before custody and internal balance accounting.",
        "category": "wormhole-decimal-dust",
    },
    {
        "id": "interop-inv-ccip-auth",
        "statement": "CCIP receivers validate router, sourceChainSelector, and decoded sender against an allowlist.",
        "category": "ccip-receive-validation",
    },
    {
        "id": "interop-inv-arbsys-l2",
        "statement": "Arbitrum L2 contracts use ArbSys.arbBlockNumber() for L2 blocks and verify sequencer uptime before trusting oracle prices.",
        "category": "arbsys-l2-assumptions",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    """Build the Phase 2 threat model for *program_dir*."""
    fp = run_fingerprint(program_dir)
    return {
        "pack": "interop",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "protocolsDetected": fp["protocolsDetected"],
        "actors": list(_ACTORS),
        "invariants": list(_INVARIANTS),
        "categories": [
            {
                "id": c.id,
                "title": c.title,
                "defaultSeverity": c.default_severity,
                "summary": c.summary,
            }
            for c in CATEGORIES.values()
        ],
    }
