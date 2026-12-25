"""Detector: missing fsync/sync_all flush durability barrier (Laplace #301)."""

from __future__ import annotations

from audit_packs.memory_concurrency.checks._common import (
    flush_barrier_state,
    functions_for,
)
from audit_packs.memory_concurrency.detectors import DetectorContext, register
from audit_packs.memory_concurrency.findings import Finding


class MissingFlushBarrierDetector:
    id = "memconc-missing-flush-barrier"
    category = "missing-flush-barrier"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        file_map = {sf.path: sf.text for sf in ctx.sources}
        findings: list[Finding] = []
        for fn in functions_for(ctx):
            is_dur, has_bar, reason = flush_barrier_state(fn, file_map.get(fn.file, ""))
            if is_dur and not has_bar:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.90,
                    message=f"Function `{fn.name}` {reason}",
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.fid,
                    context=fn.name,
                ))
        return findings


register(MissingFlushBarrierDetector())
