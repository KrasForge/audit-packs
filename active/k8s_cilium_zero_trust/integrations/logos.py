"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.k8s_cilium_zero_trust import PACK_ID, rules_path
from audit_packs.k8s_cilium_zero_trust.checks._common import clear_cache, extract_datalog_facts
from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext
from audit_packs.k8s_cilium_zero_trust.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "cilium_policy_missing_egress": MechanismSpec(
        "missing-cilium-egress-selector",
        "CiliumNetworkPolicy/NetworkPolicy omits explicit egress selector rules",
    ),
    "cilium_policy_wildcard_egress": MechanismSpec(
        "missing-cilium-egress-selector",
        "CiliumNetworkPolicy permits wildcard egress (world/all/0.0.0.0/0/empty selector)",
    ),
    "workload_without_egress_policy": MechanismSpec(
        "missing-cilium-egress-selector",
        "Kubernetes workload lacks a matching non-wildcard Cilium egress policy",
    ),
    "privileged_or_hostpath_violation": MechanismSpec(
        "privileged-container-hostpath",
        "Workload grants privileged: true, host namespaces, dangerous caps, or hostPath mounts",
    ),
    "unpinned_image_violation": MechanismSpec(
        "unpinned-latest-image",
        "Container image or Dockerfile FROM uses :latest or omits immutable version/digest pin",
    ),
    "wildcard_rbac_violation": MechanismSpec(
        "wildcard-rbac",
        "RBAC Role/ClusterRole grants wildcard '*' or binds cluster-admin broadly",
    ),
}

OUTPUTS: tuple[str, ...] = tuple(MISSING_MECHANISMS)


def export_datalog_check(ctx: DetectorContext) -> dict[str, Any]:
    """Build a schema-valid ``logos.datalog-check-v1`` document for *ctx*."""
    facts = extract_datalog_facts(ctx)
    clear_cache(ctx)
    return build_datalog_check(
        name=PACK_ID,
        rules=rules_path().read_text(encoding="utf-8"),
        facts=facts,
        outputs=OUTPUTS,
        missing_mechanisms=MISSING_MECHANISMS,
    )


def run_datalog_check(program_dir: Path) -> dict[str, Any]:
    sources = load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    doc = export_datalog_check(ctx)
    derived, backend, skipped = run_with_logos_or_local(doc)
    return {
        "document": doc,
        "derived": derived,
        "backend": backend,
        "skippedReason": skipped,
    }
