"""Detector package for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

from audit_packs.k8s_cilium_zero_trust.checks import (  # noqa: F401
    _common,
    cilium_egress,
    privileged_hostpath,
    unpinned_image,
    wildcard_rbac,
)
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext, all_detectors, run_all
from audit_packs.k8s_cilium_zero_trust.findings import Finding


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
