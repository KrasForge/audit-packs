"""Detector: missing tenant or owner filter predicate on multi-tenant queries."""

from __future__ import annotations

from audit_packs.multitenant_rls_authz import rules_path
from audit_packs.multitenant_rls_authz.checks._common import (
    extract_datalog_facts,
    query_sites_for,
)
from audit_packs.multitenant_rls_authz.detectors import DetectorContext, register
from audit_packs.multitenant_rls_authz.findings import Finding

from audit_packs.datalog_rules import evaluate_local


class MissingTenantFilterDetector:
    id = "rls-missing-tenant-filter"
    category = "missing-tenant-filter"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        # The shipped rules decide, so the detector and the exported document agree.
        derived = evaluate_local(rules_path().read_text(encoding="utf-8"),
                                 extract_datalog_facts(ctx), ["missing_tenant_filter"])
        missing = {row[0] for row in derived["missing_tenant_filter"]}
        for qs in query_sites_for(ctx):
            if qs.site_id in missing and not qs.has_tenant_filter:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.90,
                    message=(
                        f"{qs.label} in `{qs.file}` omits a tenant/owner filter "
                        "(tenant_id, org_id, workspace_id, or owner_id)"
                    ),
                    file=qs.file,
                    line=qs.line,
                    instruction=qs.site_id,
                    context=qs.label,
                ))
        return findings


register(MissingTenantFilterDetector())
