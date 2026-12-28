"""AGENT-AMP-003: JWT/OAuth/OIDC dynamic alg selection, unpinned jku/x5u, or empty client secrets."""

from __future__ import annotations

from audit_packs.agentic_intrusion.checks._common import jwt_verifier_sites_for
from audit_packs.agentic_intrusion.detectors import DetectorContext, register
from audit_packs.agentic_intrusion.findings import Finding


class JwtAlgConfusionDetector:
    id = "agent-amp-003-jwt-alg-confusion"
    category = "unsafe-jwt-alg-or-jwks"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for site in jwt_verifier_sites_for(ctx):
            if not site.pinned:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.93,
                    message=(
                        f"AGENT-AMP-003: `{site.kind}` in `{site.file}` accepts dynamic JWT alg "
                        "headers (alg:none / RS256->HS256), unpinned jku/x5u URLs, or empty secrets"
                    ),
                    file=site.file,
                    line=site.line,
                    instruction=site.site_id,
                    context=site.detail,
                ))
        return findings


register(JwtAlgConfusionDetector())
