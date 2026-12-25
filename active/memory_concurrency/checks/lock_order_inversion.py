"""Detector: AB-BA lock-order inversions across functions."""

from __future__ import annotations

from audit_packs.memory_concurrency.checks._common import find_lock_order_inversions
from audit_packs.memory_concurrency.detectors import DetectorContext, register
from audit_packs.memory_concurrency.findings import Finding


class LockOrderInversionDetector:
    id = "memconc-lock-order-inversion"
    category = "lock-order-inversion"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for lock_a, lock_b, fn_ab, fn_ba in find_lock_order_inversions(ctx):
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.92,
                message=(
                    f"AB-BA lock-order inversion between `{lock_a}` and `{lock_b}`: "
                    f"`{fn_ab.name}` acquires `{lock_a}` -> `{lock_b}` while "
                    f"`{fn_ba.name}` acquires `{lock_b}` -> `{lock_a}`"
                ),
                file=fn_ba.file,
                line=fn_ba.line,
                instruction=f"{lock_a}<->{lock_b}",
                context=f"{fn_ab.fid}|{fn_ba.fid}",
            ))
        return findings


register(LockOrderInversionDetector())
