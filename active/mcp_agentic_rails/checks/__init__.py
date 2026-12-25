"""Detector package for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

from audit_packs.mcp_agentic_rails.checks import (  # noqa: F401
    _common,
    mcp_llm03_confused_deputy,
    mcp_path_traversal,
    mcp_spill_injection,
    mcp_ssrf,
)
from audit_packs.mcp_agentic_rails.detectors import DetectorContext, all_detectors, run_all
from audit_packs.mcp_agentic_rails.findings import Finding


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
