"""Phase 2 threat model for ``pack-agentic-intrusion-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.agentic_intrusion import PACK_ID
from audit_packs.agentic_intrusion.fingerprint import run_fingerprint
from audit_packs.agentic_intrusion.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "autonomous-llm-chainer",
        "title": "ARTEX-Class Autonomous Exploit-Chaining Swarm",
        "trusted": False,
        "capability": (
            "Enumerates routes via exposed specs/sourcemaps, calibrates soft-404 baselines, "
            "and iterates throwaway Python probes using verbose error oracles and JWT confusion."
        ),
    },
    {
        "id": "lateral-pivot-agent",
        "title": "Post-Compromise Lateral Movement Agent",
        "trusted": False,
        "capability": (
            "Harvests long-lived API tokens, CI .env files, or GitHub PATs from build layers "
            "to pivot across internal APIs and repositories without triggering circuit breakers."
        ),
    },
)

_INVARIANTS = (
    {
        "id": "amp-inv-001-no-unauth-specs",
        "statement": "Production routes never serve *.js.map, /swagger.json, /openapi.json, /v3/api-docs, GraphQL introspection, or /actuator/* without authentication.",
        "category": "exposed-api-spec-or-sourcemap",
    },
    {
        "id": "amp-inv-002-opaque-errors",
        "statement": "Exception handlers redact stack traces, SQL/ORM errors, and serde/Jackson field diagnostics before returning HTTP responses.",
        "category": "verbose-error-oracle",
    },
    {
        "id": "amp-inv-003-pinned-jwt",
        "statement": "JWT/OIDC verifiers pin explicit algorithms and trusted JWKS/key sources and forbid alg:none, RS256->HS256 confusion, unpinned jku/x5u, and empty secrets.",
        "category": "unsafe-jwt-alg-or-jwks",
    },
    {
        "id": "amp-inv-004-bounded-tokens",
        "statement": "API tokens have bounded lifetimes with per-identity anomaly circuit breakers, and build layers never embed .env files or PATs.",
        "category": "non-expiring-token-or-ci-secret",
    },
    {
        "id": "amp-inv-005-404-rate-limit",
        "statement": "HTTP ingress enforces per-IP/per-token entropy & 404-baseline rate limiting without exempting failed 4xx probes.",
        "category": "missing-404-probe-rate-limit",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "agentic_intrusion",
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
