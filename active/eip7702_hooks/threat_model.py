"""Phase 2 threat model for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.eip7702_hooks import PACK_ID
from audit_packs.eip7702_hooks.fingerprint import run_fingerprint
from audit_packs.eip7702_hooks.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "delegated-eoa",
        "title": "EIP-7702 Delegated EOA",
        "trusted": False,
        "capability": "Executes arbitrary batched smart-contract logic with msg.sender == tx.origin.",
    },
    {
        "id": "init-frontrunner",
        "title": "Delegation Front-Runner / Sweeper",
        "trusted": False,
        "capability": "Front-runs unguarded initialize() or replays signed execution payloads across chains.",
    },
    {
        "id": "direct-hook-caller",
        "title": "Direct Hook Callback Caller",
        "trusted": False,
        "capability": "Invokes external Uniswap v4 hook callbacks bypassing PoolManager.",
    },
    {
        "id": "same-tx-batch-caller",
        "title": "Intra-Transaction Multi-Call Attacker",
        "trusted": False,
        "capability": "Exploits uncleared EIP-1153 transient storage slots across calls in one transaction.",
    },
)

_INVARIANTS = (
    {
        "id": "eip7702-inv-no-tx-origin",
        "statement": "Security gates never assume tx.origin == msg.sender implies a non-contract EOA.",
        "category": "eip7702-eoa-assumption",
    },
    {
        "id": "eip7702-inv-no-extcodesize",
        "statement": "Security gates never assume extcodesize == 0 implies a permanently non-contract EOA.",
        "category": "eip7702-extcodesize-assumption",
    },
    {
        "id": "eip7702-inv-self-init-and-replay",
        "statement": "Delegated-EOA initializers require msg.sender == address(this); signed executions bind nonce and chain/domain.",
        "category": "eip7702-reinit-replay",
    },
    {
        "id": "eip7702-inv-v4-poolmanager",
        "statement": "Every external/public Uniswap v4 hook callback and unlockCallback enforces msg.sender == address(poolManager).",
        "category": "uniswap-v4-hook-auth",
    },
    {
        "id": "eip7702-inv-tstore-clean",
        "statement": "Every EIP-1153 transient storage lock/context slot is cleared to zero before exit.",
        "category": "eip1153-transient-lifecycle",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "eip7702_hooks",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "surfacesDetected": fp["surfacesDetected"],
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
