"""AGENT-AMP-005: Missing per-IP / per-token entropy & 404-baseline rate limiting on route probes."""

from __future__ import annotations

from audit_packs.agentic_intrusion.checks._common import ingress_rate_limit_sites_for
from audit_packs.agentic_intrusion.detectors import DetectorContext, register
from audit_packs.agentic_intrusion.findings import Finding


class Missing404RateLimitDetector:
    id = "agent-amp-005-missing-404-rate-limit"
    category = "missing-404-probe-rate-limit"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for site in ingress_rate_limit_sites_for(ctx):
            if not site.has_rate_limit:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.86,
                    message=(
                        f"AGENT-AMP-005: `{site.kind}` in `{site.file}` lacks per-IP/per-token "
                        "entropy & 404-baseline rate limiting or exempts failed 4xx route probes"
                    ),
                    file=site.file,
                    line=site.line,
                    instruction=site.site_id,
                    context=site.detail,
                ))
        return findings


register(Missing404RateLimitDetector())
