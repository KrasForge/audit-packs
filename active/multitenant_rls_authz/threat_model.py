"""Phase 2 threat model for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.multitenant_rls_authz import PACK_ID
from audit_packs.multitenant_rls_authz.fingerprint import run_fingerprint
from audit_packs.multitenant_rls_authz.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "cross-tenant-user",
        "title": "Authenticated Cross-Tenant User (Tenant B)",
        "trusted": False,
        "capability": "Holds a valid session for Tenant B and queries/mutates Tenant A object IDs or unscoped list endpoints.",
    },
    {
        "id": "rls-bypass-caller",
        "title": "Service / DB Caller Exploiting RLS Bypass",
        "trusted": False,
        "capability": "Invokes SECURITY DEFINER, BYPASSRLS, or ORM unscoped paths to read or mutate records across all tenants.",
    },
)

_INVARIANTS = (
    {
        "id": "rls-inv-tenant-filter",
        "statement": "Every SQL, JPQL, and ORM read/write against a multi-tenant table binds an authenticated tenant_id or owner_id filter.",
        "category": "missing-tenant-filter",
    },
    {
        "id": "rls-inv-idor-authz",
        "statement": "Every object-ID HTTP endpoint verifies object ownership or tenant membership before returning or mutating state.",
        "category": "idor-unchecked-object-access",
    },
    {
        "id": "rls-inv-pg-rls-enforced",
        "statement": "All multi-tenant tables enforce PostgreSQL ENABLE ROW LEVEL SECURITY with non-trivial policies and no BYPASSRLS app roles.",
        "category": "rls-bypass",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "multitenant_rls_authz",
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
