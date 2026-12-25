"""Vulnerability taxonomy for ``pack-k8s-cilium-zero-trust-v1`` (BASANOS-231)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One Kubernetes/Cilium zero-trust vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-cilium-egress-selector",
        "Missing or wildcard CiliumNetworkPolicy / NetworkPolicy egress selector",
        "high",
        "A CiliumNetworkPolicy omits an explicit egress selector, permits wildcard "
        "egress (world/all/0.0.0.0/0/empty toEndpoints), or a workload lacks an "
        "egress policy altogether.",
    ),
    Category(
        "privileged-container-hostpath",
        "Privileged container, host namespace sharing, or hostPath volume mount",
        "high",
        "A Kubernetes pod/workload sets privileged: true, allowPrivilegeEscalation: true, "
        "hostNetwork/hostPID/hostIPC, dangerous capabilities, or mounts hostPath volumes.",
    ),
    Category(
        "unpinned-latest-image",
        "Unpinned :latest or untagged container image reference",
        "medium",
        "A container image or Dockerfile FROM uses :latest or omits an explicit "
        "version/digest pin.",
    ),
    Category(
        "wildcard-rbac",
        "Wildcard Kubernetes RBAC permission or broad cluster-admin binding",
        "high",
        "A Role/ClusterRole grants wildcard '*' verbs, resources, or apiGroups, or "
        "binds cluster-admin to broad subjects.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic policy / admission test failure",
        "high",
        "A pytest or policy verification PoC run failed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
