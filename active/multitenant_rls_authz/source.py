"""Multi-language source loader and multi-tenant markers for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SourceFile, load_files

SUFFIXES: tuple[str, ...] = (".sql", ".py", ".java", ".ts", ".tsx", ".js", ".rs")

SQL_ORM_MARKER_RE = re.compile(
    r"\b(?:SELECT|UPDATE|DELETE|CREATE\s+TABLE|ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|"
    r"JpaRepository|@Query|SQLAlchemy|session\.query|select\(|prisma\.|sqlx::query)\b",
    re.IGNORECASE,
)
TENANT_MARKER_RE = re.compile(
    r"\b(?:tenant_id|tenantId|org_id|orgId|organization_id|workspace_id|account_id|"
    r"owner_id|ownerId|current_tenant|row_security|BYPASSRLS|PreAuthorize)\b",
    re.IGNORECASE,
)
API_ROUTE_MARKER_RE = re.compile(
    r"@\s*(?:app|router)\.(?:get|post|put|patch|delete)\b"
    r"|@\s*(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\b"
    r"|\b(?:router|app)\.(?:get|post|put|patch|delete)\s*\(",
)


def load_program(program_dir: Path) -> list[SourceFile]:
    return load_files(program_dir, suffixes=SUFFIXES)
