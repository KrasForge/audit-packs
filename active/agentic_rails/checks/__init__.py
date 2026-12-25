"""Detector package for ``pack-agentic-rails-v1``."""

from __future__ import annotations

from audit_packs.agentic_rails.checks import (  # noqa: F401
    _common,
    erc8004_uri_domain_proof,
    mcp_tool_poisoning,
    mcp_unbounded_output,
    x402_settlement_replay,
)
from audit_packs.agentic_rails.detectors import DetectorContext, all_detectors, run_all
from audit_packs.agentic_rails.findings import Finding


def load() -> None:
    """No-op hook; importing the package registers every detector."""


def run_findings(ctx: DetectorContext) -> dict:
    findings: list[Finding] = run_all(ctx)
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    _common.clear_cache(ctx)
    return {
        "findings": [f.to_dict() for f in findings],
        "detectorsRun": [d.id for d in all_detectors()],
        "toolsRun": [],
        "counts": counts,
    }
