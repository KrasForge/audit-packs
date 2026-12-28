"""Fingerprint artefact builder for ``pack-agentic-intrusion-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.agentic_intrusion import PACK_ID, source
from audit_packs.agentic_intrusion.checks._common import (
    clear_cache,
    error_oracle_sites_for,
    ingress_rate_limit_sites_for,
    jwt_verifier_sites_for,
    spec_exposure_sites_for,
    token_secret_sites_for,
)
from audit_packs.agentic_intrusion.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    spec_sites = spec_exposure_sites_for(ctx)
    error_sites = error_oracle_sites_for(ctx)
    jwt_sites = jwt_verifier_sites_for(ctx)
    token_sites = token_secret_sites_for(ctx)
    ingress_sites = ingress_rate_limit_sites_for(ctx)
    clear_cache(ctx)
    joined = "\n".join(sf.text for sf in sources)

    surfaces: list[str] = []
    if source.SPEC_EXPOSURE_MARKER_RE.search(joined):
        surfaces.append("spec-and-sourcemap")
    if source.ERROR_ORACLE_MARKER_RE.search(joined):
        surfaces.append("error-handlers")
    if source.JWT_AUTH_MARKER_RE.search(joined):
        surfaces.append("jwt-oidc-auth")
    if source.TOKEN_SECRET_MARKER_RE.search(joined):
        surfaces.append("tokens-and-ci-secrets")
    if source.INGRESS_MARKER_RE.search(joined):
        surfaces.append("http-ingress-rate-limit")

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "surfacesDetected": surfaces,
        "isAgenticAmplifierSurface": bool(surfaces),
        "fileCount": len(sources),
        "specSiteCount": len(spec_sites),
        "errorSiteCount": len(error_sites),
        "jwtSiteCount": len(jwt_sites),
        "tokenSiteCount": len(token_sites),
        "ingressSiteCount": len(ingress_sites),
        "notes": "" if surfaces else "No agentic feedback-amplifier surfaces detected.",
    }
