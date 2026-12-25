"""Kubernetes & Cilium Zero-Trust Security Pack (``pack-k8s-cilium-zero-trust-v1``, BASANOS-231).

Covers ``infra_policy`` Kubernetes, Cilium, Kyverno, and container hardening
failure modes:
- Missing or wildcard CiliumNetworkPolicy / NetworkPolicy egress selectors
- ``privileged: true`` containers, host-namespace sharing, and ``hostPath`` mounts
- Unpinned ``:latest`` or untagged container images in manifests and Dockerfiles
- Wildcard Kubernetes RBAC (``*`` verbs/resources/apiGroups) and broad ``cluster-admin`` bindings
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-k8s-cilium-zero-trust-v1"
PACK_NAME = "k8s_cilium_zero_trust"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
