"""Detector: cross-ecosystem /proc/self/environ & credential harvesting (UNK_DeadDrop)."""

from __future__ import annotations

from audit_packs.supply_chain_hooks.checks._common import hook_units_for
from audit_packs.supply_chain_hooks.detectors import DetectorContext, register
from audit_packs.supply_chain_hooks.findings import Finding


class ProcEnvironHarvestDetector:
    id = "sc-proc-environ-harvest"
    category = "proc-environ-harvest"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for u in hook_units_for(ctx):
            if u.reads_proc_or_creds:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.95,
                    message=(
                        f"UNK_DeadDrop pattern in {u.ecosystem} hook `{u.unit_id}`: "
                        "reads /proc/self/environ, host credentials, or bulk environment variables"
                    ),
                    file=u.file,
                    line=u.line,
                    instruction=u.unit_id,
                    context=u.unit_id,
                ))
        return findings


register(ProcEnvironHarvestDetector())
