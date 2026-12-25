"""Detector: suspicious Python setup.py install-time network or obfuscated execution hooks."""

from __future__ import annotations

from audit_packs.supply_chain_hooks.checks._common import hook_units_for
from audit_packs.supply_chain_hooks.detectors import DetectorContext, register
from audit_packs.supply_chain_hooks.findings import Finding


class PythonSetupHookDetector:
    id = "sc-python-setup-hook"
    category = "python-setup-hook"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for u in hook_units_for(ctx):
            if u.ecosystem == "python" and (u.has_outbound or u.has_obfuscation):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.92,
                    message=f"Python setup/build hook `{u.file}` is suspicious: {'; '.join(u.reasons)}",
                    file=u.file,
                    line=u.line,
                    instruction=u.unit_id,
                    context=u.file,
                ))
        return findings


register(PythonSetupHookDetector())
