"""Detector: suspicious npm preinstall/install/postinstall lifecycle hooks."""

from __future__ import annotations

from audit_packs.supply_chain_hooks.checks._common import hook_units_for
from audit_packs.supply_chain_hooks.detectors import DetectorContext, register
from audit_packs.supply_chain_hooks.findings import Finding


class NpmLifecycleHookDetector:
    id = "sc-npm-lifecycle-hook"
    category = "npm-lifecycle-hook"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for u in hook_units_for(ctx):
            if u.ecosystem == "npm" and (u.has_outbound or u.has_obfuscation):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.93,
                    message=f"npm lifecycle hook `{u.unit_id}` is suspicious: {'; '.join(u.reasons)}",
                    file=u.file,
                    line=u.line,
                    instruction=u.unit_id,
                    context=u.unit_id,
                ))
        return findings


register(NpmLifecycleHookDetector())
