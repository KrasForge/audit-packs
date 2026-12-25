"""Fingerprint artefact builder for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.k8s_cilium_zero_trust import PACK_ID, source
from audit_packs.k8s_cilium_zero_trust.checks._common import clear_cache, k8s_docs_for
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    docs = k8s_docs_for(ctx)
    clear_cache(ctx)
    joined = "\n".join(sf.text for sf in sources)

    surfaces: list[str] = []
    if source.K8S_MARKER_RE.search(joined):
        surfaces.append("kubernetes-cilium")
    if source.DOCKERFILE_MARKER_RE.search(joined):
        surfaces.append("container-image")

    kinds = sorted({d.kind for d in docs})

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "surfacesDetected": surfaces,
        "isInfraPolicy": bool(surfaces),
        "fileCount": len(sources),
        "manifestCount": len(docs),
        "kinds": kinds,
        "notes": "" if surfaces else "No Kubernetes, Cilium, or Dockerfile markers detected.",
    }
