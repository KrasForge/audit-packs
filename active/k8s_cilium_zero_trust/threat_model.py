"""Phase 2 threat model for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.k8s_cilium_zero_trust import PACK_ID
from audit_packs.k8s_cilium_zero_trust.fingerprint import run_fingerprint
from audit_packs.k8s_cilium_zero_trust.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "compromised-pod",
        "title": "Compromised Workload Pod",
        "trusted": False,
        "capability": "Attempts unrestricted egress exfiltration, container escape via privileged/hostPath, or lateral API calls via wildcard RBAC.",
    },
    {
        "id": "registry-tag-poisoner",
        "title": "Upstream Mutable-Tag Supply-Chain Adversary",
        "trusted": False,
        "capability": "Re-points mutable :latest container tags to inject malicious layers on pod restart.",
    },
)

_INVARIANTS = (
    {
        "id": "k8s-inv-cilium-egress",
        "statement": "Every workload is bound by a CiliumNetworkPolicy/NetworkPolicy specifying non-wildcard egress selectors.",
        "category": "missing-cilium-egress-selector",
    },
    {
        "id": "k8s-inv-unprivileged-pod",
        "statement": "Workloads run unprivileged without allowPrivilegeEscalation, host namespaces, dangerous caps, or hostPath mounts.",
        "category": "privileged-container-hostpath",
    },
    {
        "id": "k8s-inv-pinned-images",
        "statement": "Every container image and Dockerfile base pins an immutable version tag or @sha256 digest (never :latest).",
        "category": "unpinned-latest-image",
    },
    {
        "id": "k8s-inv-least-priv-rbac",
        "statement": "RBAC Roles/ClusterRoles avoid wildcard '*' grants and never bind cluster-admin to broad subjects.",
        "category": "wildcard-rbac",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "k8s_cilium_zero_trust",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "surfacesDetected": fp["surfacesDetected"],
        "actors": list(_ACTORS),
        "invariants": list(_INVARIANTS),
        "categories": [
            {
                "id": c.id,
                "title": c.title,
                "defaultSeverity": c.default_severity,
                "summary": c.summary,
            }
            for c in CATEGORIES.values()
        ],
    }
