"""Vulnerability taxonomy for ``pack-multitenant-rls-authz-v1`` (BASANOS-231)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One multi-tenant RLS/authz vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-tenant-filter",
        "Missing tenant or owner filter predicate on multi-tenant query",
        "high",
        "A SQL query, Spring @Query/JPQL method, or ORM repository operation on a "
        "multi-tenant table omits tenant_id/org_id/owner_id scoping.",
    ),
    Category(
        "idor-unchecked-object-access",
        "Insecure Direct Object Reference (IDOR) on object-ID endpoint",
        "high",
        "A FastAPI, Spring, or Express endpoint loads or mutates a resource by "
        "caller-supplied object ID without verifying tenant or owner membership.",
    ),
    Category(
        "rls-bypass",
        "PostgreSQL Row-Level Security (RLS) omission or bypass",
        "high",
        "A multi-tenant table lacks ENABLE ROW LEVEL SECURITY, grants BYPASSRLS, "
        "defines a wildcard USING (true) policy, disables row_security, or invokes "
        "an ORM tenant-filter bypass.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic multi-actor PoC failure",
        "high",
        "A multi-actor pytest or JUnit PoC run failed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
