"""Detector: Time-of-Check to Time-of-Use (TOCTOU) filesystem and lock-gap races."""

from __future__ import annotations

from audit_packs.memory_concurrency.checks._common import (
    functions_for,
    toctou_state,
)
from audit_packs.memory_concurrency.detectors import DetectorContext, register
from audit_packs.memory_concurrency.findings import Finding


class ToctouRaceDetector:
    id = "memconc-toctou-race"
    category = "toctou-race"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in functions_for(ctx):
            is_toc, has_guard, reason = toctou_state(fn)
            if is_toc and not has_guard:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.88,
                    message=f"Function `{fn.name}` exhibits TOCTOU race: {reason}",
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.fid,
                    context=fn.name,
                ))
        return findings


register(ToctouRaceDetector())
