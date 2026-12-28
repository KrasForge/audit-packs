"""Vulnerability taxonomy for ``pack-agentic-intrusion-v1``."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One agentic-intrusion feedback-amplifier vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "exposed-api-spec-or-sourcemap",
        "AGENT-AMP-001: Unauthenticated source maps, OpenAPI/Swagger, GraphQL introspection, or Actuator",
        "high",
        "Production bundle or static route serves *.js.map, /swagger.json, /openapi.json, "
        "/v3/api-docs, GraphQL introspection, or /actuator/* without authentication.",
        references=["AGENT-AMP-001"],
    ),
    Category(
        "verbose-error-oracle",
        "AGENT-AMP-002: Verbose exception handler leaking stack traces or SQL/ORM/deser error oracle",
        "high",
        "An exception handler returns raw stack traces, SQL/Prisma/ORM parser errors, "
        "serde/Jackson field-mismatch messages, or template AST errors to callers.",
        references=["AGENT-AMP-002"],
    ),
    Category(
        "unsafe-jwt-alg-or-jwks",
        "AGENT-AMP-003: JWT/OAuth/OIDC dynamic alg selection, unpinned jku/x5u, or empty client secret",
        "high",
        "A JWT or OIDC verifier accepts dynamic alg headers (alg:none / RS256->HS256 confusion), "
        "fetches unpinned jku/x5u URLs, disables signature checks, or uses an empty secret.",
        references=["AGENT-AMP-003"],
    ),
    Category(
        "non-expiring-token-or-ci-secret",
        "AGENT-AMP-004: Non-expiring API token, CI .env/PAT in build layer, or missing circuit breaker",
        "high",
        "Issues non-expiring or multi-year API tokens without per-identity anomaly circuit breakers, "
        "or embeds CI .env / GitHub PAT credentials into build layers.",
        references=["AGENT-AMP-004"],
    ),
    Category(
        "missing-404-probe-rate-limit",
        "AGENT-AMP-005: Missing per-IP / per-token entropy & 404-baseline rate limiting",
        "medium",
        "HTTP ingress or API router lacks 404-probe rate limiting or exempts failed 4xx probes "
        "from rate limits, enabling soft-404 baseline calibration and high-speed route fuzzing.",
        references=["AGENT-AMP-005"],
    ),
    Category(
        "dynamic-violation",
        "Dynamic agentic-intrusion PoC failure",
        "high",
        "A dynamic pytest PoC run failed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
