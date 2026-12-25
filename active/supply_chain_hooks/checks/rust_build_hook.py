"""Detector: suspicious Rust build.rs and proc-macro outbound/obfuscated hooks."""

from __future__ import annotations

from audit_packs.supply_chain_hooks.checks._common import hook_units_for
from audit_packs.supply_chain_hooks.detectors import DetectorContext, register
from audit_packs.supply_chain_hooks.findings import Finding


class RustBuildHookExfilDetector:
    id = "sc-rust-build-hook-exfil"
    category = "rust-build-hook-exfil"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for u in hook_units_for(ctx):
            if u.ecosystem == "rust" and (u.has_outbound or u.has_obfuscation):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.93,
                    message=f"Rust build/proc-macro hook `{u.file}` is suspicious: {'; '.join(u.reasons)}",
                    file=u.file,
                    line=u.line,
                    instruction=u.unit_id,
                    context=u.file,
                ))
        return findings


register(RustBuildHookExfilDetector())
