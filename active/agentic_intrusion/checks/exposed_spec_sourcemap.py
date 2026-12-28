"""AGENT-AMP-001: Unauthenticated source maps, OpenAPI/Swagger, GraphQL introspection, or Actuator."""

from __future__ import annotations

from audit_packs.agentic_intrusion.checks._common import spec_exposure_sites_for
from audit_packs.agentic_intrusion.detectors import DetectorContext, register
from audit_packs.agentic_intrusion.findings import Finding


class ExposedSpecSourcemapDetector:
    id = "agent-amp-001-exposed-spec-sourcemap"
    category = "exposed-api-spec-or-sourcemap"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for site in spec_exposure_sites_for(ctx):
            if not site.auth_guarded:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.92,
                    message=(
                        f"AGENT-AMP-001: `{site.kind}` in `{site.file}` exposes source maps, "
                        "API schemas, GraphQL introspection, or Actuator endpoints without auth"
                    ),
                    file=site.file,
                    line=site.line,
                    instruction=site.site_id,
                    context=site.detail,
                ))
        return findings


register(ExposedSpecSourcemapDetector())
