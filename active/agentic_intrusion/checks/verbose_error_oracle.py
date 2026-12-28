"""AGENT-AMP-002: Verbose exception handlers leaking stack traces or SQL/ORM/deser error oracles."""

from __future__ import annotations

from audit_packs.agentic_intrusion.checks._common import error_oracle_sites_for
from audit_packs.agentic_intrusion.detectors import DetectorContext, register
from audit_packs.agentic_intrusion.findings import Finding


class VerboseErrorOracleDetector:
    id = "agent-amp-002-verbose-error-oracle"
    category = "verbose-error-oracle"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for site in error_oracle_sites_for(ctx):
            if not site.redacts_error:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.90,
                    message=(
                        f"AGENT-AMP-002: `{site.kind}` in `{site.file}` returns raw stack traces, "
                        "SQL/ORM parser errors, or deserializer diagnostics to callers without redaction"
                    ),
                    file=site.file,
                    line=site.line,
                    instruction=site.site_id,
                    context=site.detail,
                ))
        return findings


register(VerboseErrorOracleDetector())
