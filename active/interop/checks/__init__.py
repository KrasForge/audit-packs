"""Detector package for ``pack-interop-v1``."""

from __future__ import annotations

from audit_packs.interop.checks import (  # noqa: F401
    _common,
    arbsys_l2_checks,
    ccip_receive_auth,
    lz_compose_auth,
    lz_ordered_revert_grief,
    wormhole_dust_truncation,
)
from audit_packs.interop.detectors import DetectorContext, all_detectors, run_all
from audit_packs.interop.findings import Finding


def load() -> None:
    """No-op hook; importing the package registers every detector."""


def run_findings(ctx: DetectorContext) -> dict:
    """Run every registered detector and assemble the ``findings.json`` payload."""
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
