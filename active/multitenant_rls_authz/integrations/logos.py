"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.multitenant_rls_authz import PACK_ID, rules_path
from audit_packs.multitenant_rls_authz.checks._common import clear_cache, extract_datalog_facts
from audit_packs.multitenant_rls_authz.detectors import DetectorContext
from audit_packs.multitenant_rls_authz.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "missing_tenant_filter": MechanismSpec(
        "missing-tenant-filter",
        "SQL/JPQL/ORM query omits tenant_id/org_id/owner_id filter predicate",
    ),
    "idor_unchecked_endpoint": MechanismSpec(
        "idor-unchecked-object-access",
        "Object-ID HTTP endpoint omits owner/tenant authorization check",
    ),
    "unprotected_rls_table": MechanismSpec(
        "rls-bypass",
        "Multi-tenant SQL table lacks ENABLE ROW LEVEL SECURITY",
    ),
    "explicit_rls_bypass": MechanismSpec(
        "rls-bypass",
        "Explicit BYPASSRLS role, wildcard USING (true) policy, or ORM unscoped bypass",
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
