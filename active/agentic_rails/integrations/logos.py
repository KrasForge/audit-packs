"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-agentic-rails-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.agentic_rails import PACK_ID, rules_path
from audit_packs.agentic_rails.checks._common import clear_cache, extract_datalog_facts
from audit_packs.agentic_rails.detectors import DetectorContext
from audit_packs.agentic_rails.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "erc8004_unauthed_uri_update": MechanismSpec(
        "erc8004-uri-domain-proof",
        "ERC-8004 URI update lacks agentId ownership authorization",
    ),
    "erc8004_unverified_domain_uri": MechanismSpec(
        "erc8004-uri-domain-proof",
        "ERC-8004 URI mutation lacks domain proof or metadata content-hash binding",
    ),
    "x402_replay_missing_nonce": MechanismSpec(
        "x402-settlement-replay",
        "x402 payment handler does not consume payment nonce/hash",
    ),
    "x402_missing_deadline": MechanismSpec(
        "x402-settlement-replay",
        "x402 payment handler does not enforce validBefore/deadline",
    ),
    "x402_unsettled_fulfillment": MechanismSpec(
        "x402-settlement-replay",
        "x402 handler serves paid resource without confirming settlement first",
    ),
    "x402_unlimited_allowance_race": MechanismSpec(
        "x402-settlement-replay",
        "x402 integration grants unlimited uint256.max allowance",
    ),
    "mcp_poisoned_tool": MechanismSpec(
        "mcp-tool-poisoning",
        "MCP tool manifest contains prompt-injection directives or hidden Unicode",
    ),
    "mcp_rugpull_dynamic_desc": MechanismSpec(
        "mcp-tool-poisoning",
        "MCP tool description dynamically interpolates untrusted external content",
    ),
    "mcp_unbounded_tool_output": MechanismSpec(
        "mcp-unbounded-output",
        "MCP tool handler returns external/unbounded reads with no size cap",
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
