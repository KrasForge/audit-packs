"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-agentic-intrusion-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.agentic_intrusion import PACK_ID, rules_path
from audit_packs.agentic_intrusion.checks._common import clear_cache, extract_datalog_facts
from audit_packs.agentic_intrusion.detectors import DetectorContext
from audit_packs.agentic_intrusion.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "unauth_api_spec_exposure": MechanismSpec(
        "exposed-api-spec-or-sourcemap",
        "AGENT-AMP-001: Source map, OpenAPI/Swagger, GraphQL introspection, or Actuator exposed without auth",
    ),
    "unredacted_error_oracle": MechanismSpec(
        "verbose-error-oracle",
        "AGENT-AMP-002: Exception handler leaks stack trace, SQL/ORM, or deserializer error oracle",
    ),
    "unsafe_jwt_or_oidc_verifier": MechanismSpec(
        "unsafe-jwt-alg-or-jwks",
        "AGENT-AMP-003: JWT/OIDC verifier accepts dynamic alg, unpinned jku/x5u, or empty secret",
    ),
    "long_lived_token_or_leaked_pat": MechanismSpec(
        "non-expiring-token-or-ci-secret",
        "AGENT-AMP-004: Non-expiring token without circuit breaker or leaked CI .env / PAT",
    ),
    "missing_probe_rate_limit": MechanismSpec(
        "missing-404-probe-rate-limit",
        "AGENT-AMP-005: HTTP ingress lacks per-IP/per-token entropy & 404-baseline rate limiting",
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
