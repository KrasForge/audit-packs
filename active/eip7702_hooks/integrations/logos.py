"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.eip7702_hooks import PACK_ID, rules_path
from audit_packs.eip7702_hooks.checks._common import clear_cache, extract_datalog_facts
from audit_packs.eip7702_hooks.detectors import DetectorContext
from audit_packs.eip7702_hooks.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "eip7702_tx_origin_break": MechanismSpec(
        "eip7702-eoa-assumption",
        "Function relies on tx.origin == msg.sender which EIP-7702 delegated EOAs bypass",
    ),
    "eip7702_extcodesize_break": MechanismSpec(
        "eip7702-extcodesize-assumption",
        "Function gates on extcodesize/code.length without checking EIP-7702 0xef0100 prefix",
    ),
    "eip7702_unprotected_init": MechanismSpec(
        "eip7702-reinit-replay",
        "Delegated-EOA initializer lacks msg.sender == address(this) self-call check",
    ),
    "eip7702_sig_replay": MechanismSpec(
        "eip7702-reinit-replay",
        "Signed execution omits consumed nonce binding",
    ),
    "eip7702_cross_chain_replay": MechanismSpec(
        "eip7702-reinit-replay",
        "Signed execution omits block.chainid / EIP-712 domain separator",
    ),
    "v4_hook_missing_pm_auth": MechanismSpec(
        "uniswap-v4-hook-auth",
        "External Uniswap v4 hook callback lacks PoolManager authorization",
    ),
    "eip1153_dirty_transient_slot": MechanismSpec(
        "eip1153-transient-lifecycle",
        "EIP-1153 transient storage slot is written without being cleared to zero",
    ),
}

OUTPUTS: tuple[str, ...] = tuple(MISSING_MECHANISMS)


def export_datalog_check(ctx: DetectorContext) -> dict[str, Any]:
    """Build a schema-valid ``logos.datalog-check-v1`` document for *ctx*."""
    facts = extract_datalog_facts(ctx)
    clear_cache(ctx)
    return build_datalog_check(
        name=PACK_ID,
        rules=rules_path().read_text(encoding="utf-8"),
        facts=facts,
        outputs=OUTPUTS,
        missing_mechanisms=MISSING_MECHANISMS,
    )


def run_datalog_check(program_dir: Path) -> dict[str, Any]:
    sources = load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    doc = export_datalog_check(ctx)
    derived, backend, skipped = run_with_logos_or_local(doc)
    return {
        "document": doc,
        "derived": derived,
        "backend": backend,
        "skippedReason": skipped,
    }
