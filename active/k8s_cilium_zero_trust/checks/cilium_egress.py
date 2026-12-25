"""Detector: missing or wildcard CiliumNetworkPolicy / NetworkPolicy egress selector."""

from __future__ import annotations

from audit_packs.k8s_cilium_zero_trust.checks._common import egress_policy_states
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext, register
from audit_packs.k8s_cilium_zero_trust.findings import Finding


class MissingCiliumEgressSelectorDetector:
    id = "k8s-missing-cilium-egress-selector"
    category = "missing-cilium-egress-selector"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        policies, workloads = egress_policy_states(ctx)

        for doc, _has_sel, _has_wild, reasons in policies:
            if reasons:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.93,
                    message=f"{doc.kind} `{doc.name}` violates zero-trust egress: {'; '.join(reasons)}",
                    file=doc.file,
                    line=doc.start_line,
                    instruction=doc.doc_id,
                    context=doc.name,
                ))

        for doc, covered in workloads:
            if not covered:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.88,
                    message=(
                        f"{doc.kind} `{doc.name}` has no matching CiliumNetworkPolicy / "
                        "NetworkPolicy with an explicit non-wildcard egress selector"
                    ),
                    file=doc.file,
                    line=doc.start_line,
                    instruction=doc.doc_id,
                    context=doc.name,
                ))
        return findings


register(MissingCiliumEgressSelectorDetector())
