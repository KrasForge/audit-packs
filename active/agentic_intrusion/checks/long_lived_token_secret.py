"""AGENT-AMP-004: Long-lived non-expiring API tokens, CI .env/PATs in build layers, or missing circuit breakers."""

from __future__ import annotations

from audit_packs.agentic_intrusion.checks._common import token_secret_sites_for
from audit_packs.agentic_intrusion.detectors import DetectorContext, register
from audit_packs.agentic_intrusion.findings import Finding


class LongLivedTokenSecretDetector:
    id = "agent-amp-004-long-lived-token-secret"
    category = "non-expiring-token-or-ci-secret"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for site in token_secret_sites_for(ctx):
            if not site.bounded:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.91,
                    message=(
                        f"AGENT-AMP-004: `{site.kind}` in `{site.file}` issues non-expiring tokens "
                        "without anomaly circuit breakers or embeds CI .env / PAT secrets in build layers"
                    ),
                    file=site.file,
                    line=site.line,
                    instruction=site.site_id,
                    context=site.detail,
                ))
        return findings


register(LongLivedTokenSecretDetector())
