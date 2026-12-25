"""Fingerprint artefact builder for ``pack-multitenant-rls-authz-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.multitenant_rls_authz import PACK_ID, source
from audit_packs.multitenant_rls_authz.checks._common import (
    clear_cache,
    endpoint_sites_for,
    query_sites_for,
)
from audit_packs.multitenant_rls_authz.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    queries = query_sites_for(ctx)
    endpoints = endpoint_sites_for(ctx)
    clear_cache(ctx)
    joined = "\n".join(sf.text for sf in sources)

    surfaces: list[str] = []
    if source.SQL_ORM_MARKER_RE.search(joined):
        surfaces.append("sql-orm")
    if source.TENANT_MARKER_RE.search(joined):
        surfaces.append("multitenant-rls")
    if source.API_ROUTE_MARKER_RE.search(joined):
        surfaces.append("http-endpoints")

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "surfacesDetected": surfaces,
        "isMultitenantApp": bool(surfaces),
        "fileCount": len(sources),
        "querySiteCount": len(queries),
        "endpointCount": len(endpoints),
        "notes": "" if surfaces else "No SQL/ORM, multi-tenant RLS, or HTTP route markers detected.",
    }
