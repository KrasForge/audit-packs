"""Detector: PostgreSQL RLS policy omissions, BYPASSRLS roles, and ORM tenant bypasses."""

from __future__ import annotations

from audit_packs.multitenant_rls_authz.checks._common import rls_tables_and_bypasses
from audit_packs.multitenant_rls_authz.detectors import DetectorContext, register
from audit_packs.multitenant_rls_authz.findings import Finding


class RlsBypassDetector:
    id = "rls-bypass-policy-or-role"
    category = "rls-bypass"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        tables, bypasses = rls_tables_and_bypasses(ctx)
        for tname, file_path, ln, enabled in tables:
            if not enabled:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.91,
                    message=(
                        f"Multi-tenant table `{tname}` declares a tenant/owner column "
                        "without `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`"
                    ),
                    file=file_path,
                    line=ln,
                    instruction=tname,
                    context=tname,
                ))
        for bp in bypasses:
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.92,
                message=f"RLS bypass detected in `{bp.file}`: {bp.reason}",
                file=bp.file,
                line=bp.line,
                instruction=bp.site_id,
                context=bp.reason,
            ))
        return findings


register(RlsBypassDetector())
