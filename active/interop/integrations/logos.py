"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-interop-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.interop import PACK_ID, rules_path
from audit_packs.interop.checks._common import clear_cache, extract_datalog_facts
from audit_packs.interop.detectors import DetectorContext
from audit_packs.interop.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "lz_compose_missing_endpoint": MechanismSpec(
        "lz-compose-auth",
        "lzCompose lacks msg.sender == endpoint authorization",
    ),
    "lz_compose_missing_sender": MechanismSpec(
        "lz-compose-auth",
        "lzCompose lacks _from == trusted OApp validation",
    ),
    "lz_ordered_revert_grief": MechanismSpec(
        "lz-ordered-queue-grief",
        "Ordered _lzReceive executes an unguarded external call without nonblocking recovery",
    ),
    "wormhole_dust_unnormalized": MechanismSpec(
        "wormhole-decimal-dust",
        "Wormhole bridge transfer lacks >8-decimal dust normalization",
    ),
    "ccip_missing_router_auth": MechanismSpec(
        "ccip-receive-validation",
        "CCIP receiver lacks router caller authorization",
    ),
    "ccip_missing_source_auth": MechanismSpec(
        "ccip-receive-validation",
        "CCIP receiver lacks sourceChainSelector allowlist validation",
    ),
    "ccip_missing_sender_auth": MechanismSpec(
        "ccip-receive-validation",
        "CCIP receiver lacks decoded sender allowlist validation",
    ),
    "arbsys_l1_block_misuse": MechanismSpec(
        "arbsys-l2-assumptions",
        "Arbitrum L2 function uses L1 block.number instead of ArbSys.arbBlockNumber()",
    ),
    "arbsys_missing_sequencer_check": MechanismSpec(
        "arbsys-l2-assumptions",
        "Arbitrum L2 oracle consumer lacks sequencer uptime feed validation",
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
    """Load *program_dir*, build its ``logos.datalog-check-v1`` doc, and evaluate it."""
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
