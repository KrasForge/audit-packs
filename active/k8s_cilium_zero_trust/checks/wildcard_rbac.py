"""Detector: wildcard Kubernetes RBAC rules and broad cluster-admin bindings."""

from __future__ import annotations

from audit_packs.k8s_cilium_zero_trust.checks._common import (
    k8s_docs_for,
    rbac_wildcard_state,
)
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext, register
from audit_packs.k8s_cilium_zero_trust.findings import Finding


class WildcardRbacDetector:
    id = "k8s-wildcard-rbac"
    category = "wildcard-rbac"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for doc in k8s_docs_for(ctx):
            is_rbac, has_wild, reason = rbac_wildcard_state(doc)
            if is_rbac and has_wild:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.94,
                    message=f"{doc.kind} `{doc.name}` violates least-privilege RBAC: {reason}",
                    file=doc.file,
                    line=doc.start_line,
                    instruction=doc.doc_id,
                    context=doc.name,
                ))
        return findings


register(WildcardRbacDetector())
