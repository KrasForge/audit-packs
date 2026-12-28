"""Shared extractors and Datalog fact generation for ``pack-agentic-intrusion-v1``.

Implements deterministic static analysis for ``AGENT-AMP-001`` through ``AGENT-AMP-005``
and emits facts for ``rules.dl`` (``logos.datalog-check-v1``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_packs.agentic_intrusion.detectors import DetectorContext

from audit_packs.sol_scan import SourceFile

_CACHE_KEY = "agentic_intrusion_sites"

# ── Shared Auth / Guard / Redaction Markers ─────────────────────────────────

_AUTH_GUARD_RE = re.compile(
    r"\b(?:Depends\s*\(\s*(?:require_|verify_|get_current_|auth)|require_auth|require_admin|"
    r"authenticated\s*\(|hasRole|hasAuthority|PreAuthorize|auth_required|verifyToken|"
    r"authenticate|authMiddleware|isAdmin|allow_internal_only|auth_basic)\b|"
    r"\bdeny\s+all\s*;|\binternal\s*;",
    re.IGNORECASE,
)

_DEV_ONLY_GUARD_RE = re.compile(
    r"(?:NODE_ENV\s*!==\s*['\"]production['\"]|NODE_ENV\s*===\s*['\"]development['\"]|"
    r"ENV\s*!=\s*['\"]prod|is_dev|isDevelopment|not\s+is_prod)",
    re.IGNORECASE,
)

# ── AGENT-AMP-001: Exposed Source Maps, OpenAPI/Swagger, GraphQL, Actuator ──

_SOURCEMAP_ENABLED_RE = re.compile(
    r"(?:productionBrowserSourceMaps\s*:\s*true\b|"
    r"\bsourcemap\s*:\s*(?:true|['\"](?:inline|hidden|both)['\"])|"
    r"\bsourceMap\s*:\s*true\b|"
    r"\bdevtool\s*:\s*['\"](?:inline-|cheap-module-|eval-)?source-map['\"]|"
    r"\.js\.map\b)",
    re.IGNORECASE,
)

_SOURCEMAP_DISABLED_RE = re.compile(
    r"(?:productionBrowserSourceMaps\s*:\s*false\b|\bsourcemap\s*:\s*false\b|"
    r"\bsourceMap\s*:\s*false\b|\bdevtool\s*:\s*false\b)",
    re.IGNORECASE,
)

_SPEC_ROUTE_RE = re.compile(
    r"(?:/swagger\.json|/openapi\.json|/v3/api-docs|/swagger-ui|/actuator(?:/[\w*-]+)?|"
    r"openapi_url\s*=\s*['\"][^'\"]+['\"]|docs_url\s*=\s*['\"][^'\"]+['\"])",
    re.IGNORECASE,
)

_ACTUATOR_EXPOSURE_RE = re.compile(
    r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*['\"]?(\*|[^\n'\"]*(?:env|beans|mappings|heapdump|threaddump))",
    re.IGNORECASE,
)

_GRAPHQL_INTROSPECTION_RE = re.compile(
    r"(?:\b(?:introspection|graphiql|playground)\s*[:=]\s*(?:true|True)\b|"
    r"GRAPHQL_INTROSPECTION\s*[:=]\s*(?:true|True|1)\b)",
)

_PERMIT_ALL_RE = re.compile(r"\bpermitAll\s*\(\s*\)", re.IGNORECASE)

# ── AGENT-AMP-002: Verbose Error / Stack-Trace / Deser Oracle Leaks ─────────

_ERROR_CONFIG_LEAK_RE = re.compile(
    r"(?:server\.error\.include-(?:stacktrace|message|binding-errors)\s*[:=]\s*always\b|"
    r"\bDEBUG\s*=\s*True\b|"
    r"\.run\s*\([^)]*\bdebug\s*=\s*True\b|"
    r"\bPROPAGATE_EXCEPTIONS\s*=\s*True\b)",
)

_ERROR_HANDLER_HEADER_RE = re.compile(
    r"(?:@\s*(?:app|router)\.exception_handler\b|@\s*ExceptionHandler\b|"
    r"\bapp\.use\s*\(\s*(?:async\s*)?\(\s*(?:err|error)\s*,\s*req\s*,\s*res|"
    r"\bexcept\s+[A-Za-z0-9_.,\s()]+:|"
    r"\bcatch\s*\(\s*(?:[A-Za-z0-9_<>]+\s+)?(?:err|error|ex|e)\s*\)|"
    r"\bErr\s*\(\s*(?:err|e)\s*\)\s*=>)",
)

_RAW_ERROR_SINK_RE = re.compile(
    r"(?:traceback\.format_exc\s*\(|"
    r"ExceptionUtils\.getStackTrace\s*\(|"
    r"\b(?:err|error|ex)\.stack\b|"
    r"\b(?:err|error|ex)\.getStackTrace\s*\(|"
    r"\b(?:err|error|ex)\.sqlMessage\b|"
    r"\b(?:err|error|ex|exc)\.orig\b|"
    r"(?:JSONResponse|jsonify|res\.(?:status\([^)]*\)\.)?(?:json|send)|ResponseEntity|http\.Error)\s*\([^;\n]*"
    r"(?:str\s*\(\s*(?:e|ex|exc|err|error)\s*\)|repr\s*\(\s*(?:e|ex|exc|err|error)\s*\)|"
    r"(?:err|error|ex)\.message\b|(?:err|error|ex)\.getMessage\s*\(\)|(?:err|error)\.Error\s*\(\)|"
    r"format!\s*\(\s*\"[^\"]*\{(?:err|e):?\??\}\")|"
    r"StatusCode::(?:BAD_REQUEST|INTERNAL_SERVER_ERROR)\s*,\s*format!\s*\(\s*\"[^\"]*\{(?:err|e):?\??\}\")",
)

_ERROR_REDACTOR_RE = re.compile(
    r"\b(?:redact_error|sanitize_error|opaque_error|mask_error|safe_error_response|"
    r"internal_error|request_id|correlation_id)\b",
    re.IGNORECASE,
)

# ── AGENT-AMP-003: JWT / OAuth / OIDC Alg Confusion, Unpinned jku/x5u, Empty Secret

_JWT_CALL_RE = re.compile(
    r"\b(?:jwt\.(?:decode|verify|Parse)|jsonwebtoken::decode|JWT\.require)\s*\(",
)

_JWT_DISABLE_SIG_RE = re.compile(
    r"(?:verify_signature['\"]?\s*[:=]\s*(?:False|false)|"
    r"\bverify\s*=\s*False\b|"
    r"insecure_disable_signature_validation\s*\(\)|"
    r"algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"])",
    re.IGNORECASE,
)

_JWT_DYNAMIC_ALG_RE = re.compile(
    r"(?:get_unverified_header\s*\([^)]*\)\s*(?:\[\s*['\"]alg['\"]\s*\]|\.get\s*\(\s*['\"]alg['\"])|"
    r"(?:header|decoded\.header|tokenHeader)\s*(?:\[\s*['\"]alg['\"]\s*\]|\.alg\b))",
)

_JWT_MIXED_ALGS_RE = re.compile(
    r"algorithms?\s*[:=]\s*\[[^\]]*['\"](?:RS|ES|PS)\d{3}['\"][^\]]*['\"]HS\d{3}['\"]|"
    r"algorithms?\s*[:=]\s*\[[^\]]*['\"]HS\d{3}['\"][^\]]*['\"](?:RS|ES|PS)\d{3}['\"]",
    re.IGNORECASE,
)

_JWT_PINNED_ALG_RE = re.compile(
    r"algorithms?\s*[:=]\s*\[\s*['\"](?:RS256|RS384|RS512|ES256|ES384|ES512|PS256|EdDSA|HS256|HS384|HS512)['\"]"
    r"(?:\s*,\s*['\"](?:RS256|RS384|RS512|ES256|ES384|ES512|PS256|EdDSA|HS256|HS384|HS512)['\"])*\s*\]",
)

_UNPINNED_JKU_X5U_RE = re.compile(
    r"(?:header|unverified|jwt_header|decoded\.header)\s*(?:\[\s*['\"](?:jku|x5u)['\"]\s*\]|"
    r"\.get\s*\(\s*['\"](?:jku|x5u)['\"]|\.(?:jku|x5u)\b)",
)

_JKU_PIN_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_JKU|TRUSTED_JWKS|PINNED_JWKS|JWKS_ALLOWLIST|allowed_jwks_hosts|trusted_issuers)\b",
    re.IGNORECASE,
)

_EMPTY_SECRET_RE = re.compile(
    r"\b(?:client_secret|clientSecret|JWT_SECRET|jwt_secret|OIDC_CLIENT_SECRET|OAUTH_CLIENT_SECRET)\s*[:=]\s*['\"]\s*['\"]",
)

# ── AGENT-AMP-004: Long-Lived Non-Expiring Tokens, CI .env / PATs, Missing Circuit Breaker

_HARDCODED_PAT_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk-live-[A-Za-z0-9]{16,})\b",
)

_DOCKER_ENV_LEAK_RE = re.compile(
    r"^\s*(?:COPY|ADD)\s+[^\n]*\.env(?:\.\w+)?\b|"
    r"^\s*(?:ENV|ARG)\s+(?:GITHUB_TOKEN|GH_TOKEN|API_TOKEN|CI_TOKEN|NPM_TOKEN)\s*=",
    re.IGNORECASE | re.MULTILINE,
)

_NON_EXPIRING_TOKEN_RE = re.compile(
    r"(?:\b(?:expires_in|expiresIn|token_ttl|api_token_ttl)\s*[:=]\s*(?:None|null|undefined|0|['\"]never['\"]|['\"]\d+[yY]['\"]|['\"](?:365|[4-9]\d{2}|\d{4,})d['\"])|"
    r"\b(?:never_expires|no_expiry|non_expiring)\s*[:=]\s*(?:True|true)\b|"
    r"\b(?:ttl_days|max_age_days|token_lifetime_days)\s*[:=]\s*(?:365|[4-9]\d{2}|\d{4,})\b)",
)

_BOUNDED_TOKEN_RE = re.compile(
    r"(?:\b(?:expires_in|expiresIn|ttl_seconds|token_ttl)\s*[:=]\s*(?:[1-9]\d{0,4}\b|['\"](?:\d+[smh]|[1-7]d)['\"])|"
    r"\b(?:anomaly_circuit_breaker|revoke_on_anomaly|token_circuit_breaker)\b)",
    re.IGNORECASE,
)

# ── AGENT-AMP-005: Missing Per-IP / Per-Token Entropy & 404-Baseline Rate Limiting

_EXPLICIT_RATELIMIT_DISABLE_RE = re.compile(
    r"(?:\bskipFailedRequests\s*:\s*true\b|"
    r"\brate_limit_enabled\s*[:=]\s*(?:False|false)\b|"
    r"\brateLimit\s*:\s*false\b|"
    r"\blimit_req\s+off\s*;)",
)

_INGRESS_BOOTSTRAP_RE = re.compile(
    r"(?:\bFastAPI\s*\(|\bexpress\s*\(\s*\)|\bFlask\s*\(|\bRouter::new\s*\(\s*\)|"
    r"\bgin\.Default\s*\(\s*\)|\bhttp\.NewServeMux\s*\(\s*\)|^\s*server\s*\{)",
    re.MULTILINE,
)

_ROUTE_MOUNT_RE = re.compile(
    r"(?:@\s*(?:app|router)\.(?:get|post|put|patch|delete|route)\b|"
    r"\b(?:app|router)\.(?:get|post|put|patch|delete|use)\s*\(|"
    r"\.route\s*\(|HandleFunc\s*\(|^\s*location\s+)",
    re.MULTILINE,
)

_RATE_LIMIT_GUARD_RE = re.compile(
    r"(?:\blimit_req_zone\b|\blimit_req\s+(?!off\b)|\bexpress-rate-limit\b|\brateLimit\s*\(|"
    r"\bSlowApi\b|\bLimiter\s*\(|\bRateLimiter\b|\btower_governor\b|"
    r"\bnot_found_rate_limit\b|\brate_limit_404\b|\bentropy_rate_limit\b|"
    r"\bnot_found_burst_limit\b|\bBucket4j\b|\bThrottle\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SpecExposureSite:
    site_id: str
    file: str
    line: int
    kind: str
    auth_guarded: bool
    detail: str


@dataclass(frozen=True)
class ErrorOracleSite:
    site_id: str
    file: str
    line: int
    kind: str
    redacts_error: bool
    detail: str


@dataclass(frozen=True)
class JwtVerifierSite:
    site_id: str
    file: str
    line: int
    kind: str
    pinned: bool
    detail: str


@dataclass(frozen=True)
class TokenSecretSite:
    site_id: str
    file: str
    line: int
    kind: str
    bounded: bool
    detail: str


@dataclass(frozen=True)
class IngressRateLimitSite:
    site_id: str
    file: str
    line: int
    kind: str
    has_rate_limit: bool
    detail: str


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _window(lines: list[str], line: int, before: int = 4, after: int = 8) -> str:
    lo = max(0, line - 1 - before)
    hi = min(len(lines), line - 1 + after + 1)
    return "\n".join(lines[lo:hi])


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        stripped.startswith("//")
        or stripped.startswith("#")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def _extract_spec_exposures(sf: SourceFile) -> list[SpecExposureSite]:
    sites: list[SpecExposureSite] = []
    lines = sf.lines
    seen_lines: set[int] = set()

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue
        win = _window(lines, idx, before=3, after=5)

        if _SOURCEMAP_ENABLED_RE.search(raw_line) and not _SOURCEMAP_DISABLED_RE.search(raw_line):
            guarded = bool(_AUTH_GUARD_RE.search(win) or _DEV_ONLY_GUARD_RE.search(win))
            sites.append(SpecExposureSite(
                site_id=f"{sf.path}:sourcemap:{idx}",
                file=sf.path,
                line=idx,
                kind="sourcemap_exposed",
                auth_guarded=guarded,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)
            continue

        if _ACTUATOR_EXPOSURE_RE.search(raw_line):
            guarded = bool(_AUTH_GUARD_RE.search(sf.text) and not _PERMIT_ALL_RE.search(sf.text))
            sites.append(SpecExposureSite(
                site_id=f"{sf.path}:actuator:{idx}",
                file=sf.path,
                line=idx,
                kind="actuator_exposed",
                auth_guarded=guarded,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)
            continue

        if _GRAPHQL_INTROSPECTION_RE.search(raw_line):
            guarded = bool(_AUTH_GUARD_RE.search(win) or _DEV_ONLY_GUARD_RE.search(win))
            sites.append(SpecExposureSite(
                site_id=f"{sf.path}:graphql:{idx}",
                file=sf.path,
                line=idx,
                kind="graphql_introspection",
                auth_guarded=guarded,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)
            continue

        if _SPEC_ROUTE_RE.search(raw_line):
            if "None" in raw_line and ("openapi_url" in raw_line or "docs_url" in raw_line):
                continue
            has_permit_all = bool(_PERMIT_ALL_RE.search(raw_line) or _PERMIT_ALL_RE.search(win))
            guarded = bool(_AUTH_GUARD_RE.search(win)) and not has_permit_all
            sites.append(SpecExposureSite(
                site_id=f"{sf.path}:spec:{idx}",
                file=sf.path,
                line=idx,
                kind="api_spec_or_actuator_route",
                auth_guarded=guarded,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)

    return sites


def _extract_error_oracles(sf: SourceFile) -> list[ErrorOracleSite]:
    sites: list[ErrorOracleSite] = []
    lines = sf.lines
    seen_lines: set[int] = set()

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue
        if _ERROR_CONFIG_LEAK_RE.search(raw_line):
            sites.append(ErrorOracleSite(
                site_id=f"{sf.path}:errcfg:{idx}",
                file=sf.path,
                line=idx,
                kind="verbose_error_config",
                redacts_error=False,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)

    for idx, raw_line in enumerate(lines, start=1):
        if idx in seen_lines or _is_comment_line(raw_line):
            continue
        if _ERROR_HANDLER_HEADER_RE.search(raw_line):
            block = _window(lines, idx, before=0, after=12)
            leaks_raw = bool(_RAW_ERROR_SINK_RE.search(block))
            has_redactor = bool(_ERROR_REDACTOR_RE.search(block))
            if leaks_raw:
                sites.append(ErrorOracleSite(
                    site_id=f"{sf.path}:errhandler:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="unredacted_exception_handler",
                    redacts_error=False,
                    detail=raw_line.strip()[:120],
                ))
                seen_lines.add(idx)
            elif has_redactor:
                sites.append(ErrorOracleSite(
                    site_id=f"{sf.path}:errhandler:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="redacted_exception_handler",
                    redacts_error=True,
                    detail=raw_line.strip()[:120],
                ))
                seen_lines.add(idx)
        elif _RAW_ERROR_SINK_RE.search(raw_line):
            win = _window(lines, idx, before=4, after=2)
            if not any(abs(idx - s) <= 12 for s in seen_lines):
                if not _DEV_ONLY_GUARD_RE.search(win):
                    sites.append(ErrorOracleSite(
                        site_id=f"{sf.path}:errsink:{idx}",
                        file=sf.path,
                        line=idx,
                        kind="raw_error_response_sink",
                        redacts_error=False,
                        detail=raw_line.strip()[:120],
                    ))
                    seen_lines.add(idx)

    return sites


def _extract_jwt_verifiers(sf: SourceFile) -> list[JwtVerifierSite]:
    sites: list[JwtVerifierSite] = []
    lines = sf.lines
    seen_lines: set[int] = set()

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue
        win = _window(lines, idx, before=3, after=6)

        if _EMPTY_SECRET_RE.search(raw_line):
            sites.append(JwtVerifierSite(
                site_id=f"{sf.path}:empty_secret:{idx}",
                file=sf.path,
                line=idx,
                kind="empty_client_or_jwt_secret",
                pinned=False,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)
            continue

        if _UNPINNED_JKU_X5U_RE.search(raw_line):
            pinned = bool(_JKU_PIN_GUARD_RE.search(win) or _JKU_PIN_GUARD_RE.search(sf.text))
            sites.append(JwtVerifierSite(
                site_id=f"{sf.path}:jku_x5u:{idx}",
                file=sf.path,
                line=idx,
                kind="unpinned_jku_x5u_url",
                pinned=pinned,
                detail=raw_line.strip()[:120],
            ))
            seen_lines.add(idx)
            continue

        if _JWT_CALL_RE.search(raw_line):
            call_win = _window(lines, idx, before=3, after=5)
            unsafe = bool(
                _JWT_DISABLE_SIG_RE.search(call_win)
                or _JWT_DYNAMIC_ALG_RE.search(call_win)
                or _JWT_MIXED_ALGS_RE.search(call_win)
            )
            has_pinned_alg = bool(_JWT_PINNED_ALG_RE.search(call_win))
            if unsafe:
                sites.append(JwtVerifierSite(
                    site_id=f"{sf.path}:jwt:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="dynamic_alg_or_disabled_sig",
                    pinned=False,
                    detail=raw_line.strip()[:120],
                ))
            elif has_pinned_alg:
                sites.append(JwtVerifierSite(
                    site_id=f"{sf.path}:jwt:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="pinned_jwt_verifier",
                    pinned=True,
                    detail=raw_line.strip()[:120],
                ))
            else:
                sites.append(JwtVerifierSite(
                    site_id=f"{sf.path}:jwt:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="missing_pinned_algorithms",
                    pinned=False,
                    detail=raw_line.strip()[:120],
                ))
            seen_lines.add(idx)

    return sites


def _extract_token_secrets(sf: SourceFile) -> list[TokenSecretSite]:
    sites: list[TokenSecretSite] = []
    lines = sf.lines
    is_dockerfile = "dockerfile" in sf.path.lower()

    for idx, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line):
            continue

        if _HARDCODED_PAT_RE.search(raw_line):
            sites.append(TokenSecretSite(
                site_id=f"{sf.path}:pat:{idx}",
                file=sf.path,
                line=idx,
                kind="hardcoded_pat_or_live_key",
                bounded=False,
                detail="Hardcoded PAT/live API credential in repository or CI layer",
            ))
            continue

        if is_dockerfile and _DOCKER_ENV_LEAK_RE.search(raw_line):
            if "--mount=type=secret" not in raw_line:
                sites.append(TokenSecretSite(
                    site_id=f"{sf.path}:docker_secret:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="ci_env_or_pat_in_build_layer",
                    bounded=False,
                    detail=raw_line.strip()[:120],
                ))
            continue

        if _NON_EXPIRING_TOKEN_RE.search(raw_line):
            sites.append(TokenSecretSite(
                site_id=f"{sf.path}:token_ttl:{idx}",
                file=sf.path,
                line=idx,
                kind="non_expiring_or_long_lived_token",
                bounded=False,
                detail=raw_line.strip()[:120],
            ))
            continue

        if _BOUNDED_TOKEN_RE.search(raw_line):
            sites.append(TokenSecretSite(
                site_id=f"{sf.path}:token_bounded:{idx}",
                file=sf.path,
                line=idx,
                kind="bounded_token_with_controls",
                bounded=True,
                detail=raw_line.strip()[:120],
            ))

    return sites


def _extract_ingress_rate_limits(ctx: DetectorContext) -> list[IngressRateLimitSite]:
    sites: list[IngressRateLimitSite] = []
    program_has_rate_limit = any(_RATE_LIMIT_GUARD_RE.search(sf.text) for sf in ctx.sources)

    for sf in ctx.sources:
        lines = sf.lines
        explicit_disabled = False
        for idx, raw_line in enumerate(lines, start=1):
            if _is_comment_line(raw_line):
                continue
            if _EXPLICIT_RATELIMIT_DISABLE_RE.search(raw_line):
                explicit_disabled = True
                sites.append(IngressRateLimitSite(
                    site_id=f"{sf.path}:ratelimit_off:{idx}",
                    file=sf.path,
                    line=idx,
                    kind="rate_limit_disabled_or_skips_4xx",
                    has_rate_limit=False,
                    detail=raw_line.strip()[:120],
                ))

        if explicit_disabled:
            continue

        m = _INGRESS_BOOTSTRAP_RE.search(sf.text)
        if m and _ROUTE_MOUNT_RE.search(sf.text):
            line = _line_no(sf.text, m.start())
            has_rl = bool(_RATE_LIMIT_GUARD_RE.search(sf.text) or program_has_rate_limit)
            sites.append(IngressRateLimitSite(
                site_id=f"{sf.path}:ingress:{line}",
                file=sf.path,
                line=line,
                kind="http_ingress_404_rate_limit",
                has_rate_limit=has_rl,
                detail=lines[line - 1].strip()[:120] if line - 1 < len(lines) else sf.path,
            ))

    return sites


def _scan(ctx: DetectorContext) -> dict[str, list]:
    cached = ctx._parse_cache.get(_CACHE_KEY)
    if cached is not None:
        return cached

    spec_sites: list[SpecExposureSite] = []
    error_sites: list[ErrorOracleSite] = []
    jwt_sites: list[JwtVerifierSite] = []
    token_sites: list[TokenSecretSite] = []

    for sf in ctx.sources:
        spec_sites.extend(_extract_spec_exposures(sf))
        error_sites.extend(_extract_error_oracles(sf))
        jwt_sites.extend(_extract_jwt_verifiers(sf))
        token_sites.extend(_extract_token_secrets(sf))

    ingress_sites = _extract_ingress_rate_limits(ctx)

    result = {
        "spec": spec_sites,
        "error": error_sites,
        "jwt": jwt_sites,
        "token": token_sites,
        "ingress": ingress_sites,
    }
    ctx._parse_cache[_CACHE_KEY] = result
    return result


def spec_exposure_sites_for(ctx: DetectorContext) -> list[SpecExposureSite]:
    return _scan(ctx)["spec"]


def error_oracle_sites_for(ctx: DetectorContext) -> list[ErrorOracleSite]:
    return _scan(ctx)["error"]


def jwt_verifier_sites_for(ctx: DetectorContext) -> list[JwtVerifierSite]:
    return _scan(ctx)["jwt"]


def token_secret_sites_for(ctx: DetectorContext) -> list[TokenSecretSite]:
    return _scan(ctx)["token"]


def ingress_rate_limit_sites_for(ctx: DetectorContext) -> list[IngressRateLimitSite]:
    return _scan(ctx)["ingress"]


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.pop(_CACHE_KEY, None)


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Emit ground facts for ``rules.dl`` (``logos.datalog-check-v1``)."""
    facts: dict[str, list[list[str]]] = {
        "exposed_spec_or_sourcemap": [],
        "auth_guarded_route": [],
        "error_response_sink": [],
        "redacts_internal_error": [],
        "jwt_or_oidc_verifier": [],
        "pinned_alg_and_keys": [],
        "token_or_secret_site": [],
        "bounded_ttl_or_circuit_breaker": [],
        "http_ingress_service": [],
        "has_404_entropy_rate_limit": [],
    }

    for s in spec_exposure_sites_for(ctx):
        facts["exposed_spec_or_sourcemap"].append([s.site_id])
        if s.auth_guarded:
            facts["auth_guarded_route"].append([s.site_id])

    for s in error_oracle_sites_for(ctx):
        facts["error_response_sink"].append([s.site_id])
        if s.redacts_error:
            facts["redacts_internal_error"].append([s.site_id])

    for s in jwt_verifier_sites_for(ctx):
        facts["jwt_or_oidc_verifier"].append([s.site_id])
        if s.pinned:
            facts["pinned_alg_and_keys"].append([s.site_id])

    for s in token_secret_sites_for(ctx):
        facts["token_or_secret_site"].append([s.site_id])
        if s.bounded:
            facts["bounded_ttl_or_circuit_breaker"].append([s.site_id])

    for s in ingress_rate_limit_sites_for(ctx):
        facts["http_ingress_service"].append([s.site_id])
        if s.has_rate_limit:
            facts["has_404_entropy_rate_limit"].append([s.site_id])

    return facts
