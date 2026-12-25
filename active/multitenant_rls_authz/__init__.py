"""Multi-Tenant RLS & Authorization Security Pack (``pack-multitenant-rls-authz-v1``, BASANOS-231).

Covers ``app_service`` tenant isolation and authorization failure modes across
SQL/PostgreSQL, SQLAlchemy/ORM, Java/Spring, FastAPI/Python, TypeScript, and Rust:
- Missing tenant/owner filter predicates on multi-tenant queries & repositories
- Insecure Direct Object Reference (IDOR) on HTTP/API object endpoints
- Row-Level Security (RLS) policy omissions, wildcard ``USING (true)`` policies,
  ``BYPASSRLS`` roles, and ORM tenant-filter bypasses
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-multitenant-rls-authz-v1"
PACK_NAME = "multitenant_rls_authz"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
