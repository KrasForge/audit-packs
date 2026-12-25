"""Detector: privileged containers, host namespaces, dangerous caps, and hostPath mounts."""

from __future__ import annotations

from audit_packs.k8s_cilium_zero_trust.checks._common import (
    k8s_docs_for,
    privileged_and_hostpath_hits,
)
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext, register
from audit_packs.k8s_cilium_zero_trust.findings import Finding


class PrivilegedHostPathDetector:
    id = "k8s-privileged-container-or-hostpath"
    category = "privileged-container-hostpath"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for doc in k8s_docs_for(ctx):
            hits = privileged_and_hostpath_hits(doc)
            if hits:
                first_line = min(ln for ln, _ in hits)
                labels = [lbl for _, lbl in hits]
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.94,
                    message=(
                        f"{doc.kind} `{doc.name}` grants host/container privilege: "
                        f"{', '.join(labels)}"
                    ),
                    file=doc.file,
                    line=first_line,
                    instruction=doc.doc_id,
                    context=doc.name,
                ))
        return findings


register(PrivilegedHostPathDetector())
