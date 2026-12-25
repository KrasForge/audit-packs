"""Detector: unpinned :latest or untagged container images in K8s manifests and Dockerfiles."""

from __future__ import annotations

from audit_packs.k8s_cilium_zero_trust.checks._common import image_refs_for
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext, register
from audit_packs.k8s_cilium_zero_trust.findings import Finding


class UnpinnedLatestImageDetector:
    id = "k8s-unpinned-latest-image"
    category = "unpinned-latest-image"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for img_id, file_path, ln, img, pinned in image_refs_for(ctx):
            if not pinned:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.92,
                    message=(
                        f"Container image `{img}` uses mutable `:latest` or omits an "
                        "immutable tag/@sha256 digest pin"
                    ),
                    file=file_path,
                    line=ln,
                    instruction=img_id,
                    context=img,
                ))
        return findings


register(UnpinnedLatestImageDetector())
