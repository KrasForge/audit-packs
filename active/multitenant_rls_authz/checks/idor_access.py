"""Detector: IDOR on direct object-ID endpoints without owner/tenant authorization."""

from __future__ import annotations

from audit_packs.multitenant_rls_authz.checks._common import endpoint_sites_for
from audit_packs.multitenant_rls_authz.detectors import DetectorContext, register
from audit_packs.multitenant_rls_authz.findings import Finding


class IdorUncheckedObjectAccessDetector:
    id = "rls-idor-unchecked-object-access"
    category = "idor-unchecked-object-access"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in endpoint_sites_for(ctx):
            if not ep.checks_authz:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.89,
                    message=(
                        f"Endpoint `{ep.name}` accesses a record directly by object ID "
                        "without verifying owner_id/tenant_id authorization (IDOR)"
                    ),
                    file=ep.file,
                    line=ep.line,
                    instruction=ep.site_id,
                    context=ep.name,
                ))
        return findings


register(IdorUncheckedObjectAccessDetector())
