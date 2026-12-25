"""Detector package for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks import (  # noqa: F401
    _common,
    delegation_replay_sweeper,
    extcodesize_eoa,
    tstore_dirty_lock,
    tx_origin_eoa,
    v4_hook_callback_auth,
)
from audit_packs.eip7702_hooks.detectors import DetectorContext, all_detectors, run_all
from audit_packs.eip7702_hooks.findings import Finding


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
