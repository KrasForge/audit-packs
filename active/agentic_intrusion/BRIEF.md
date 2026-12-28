# Specialist Brief — `pack-agentic-intrusion-v1` (Counter-ARTEX Agentic Feedback Amplifiers)

**Pack ID:** `pack-agentic-intrusion-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`) and `oracle_error_leak.dl` (Soufflé reference rule)

## 1. Threat Surface & Agentic Feedback Amplifiers (`AGENT-AMP-001`..`005`)

Autonomous LLM penetration-testing systems (such as ARTEX and its derivatives) rarely rely on bespoke memory-corruption zero-days. Instead, they chain **Agentic Feedback Amplifiers**—machine-readable metadata and diagnostic oracles that let throwaway probe scripts self-correct in 3–5 HTTP round-trips:

1. **`AGENT-AMP-001` — Unauthenticated API Spec, Source-Map, GraphQL Introspection, or Actuator Exposure (`agent-amp-001-exposed-spec-sourcemap`)**
   - Production builds or static routes serving `*.js.map`, `/swagger.json`, `/openapi.json`, `/v3/api-docs`, GraphQL introspection, or `/actuator/*` without authentication.
   - **Impact:** Hands autonomous recon workers the entire hidden/internal route Anchor denominator in `< 2` seconds.

2. **`AGENT-AMP-002` — Verbose Exception / Error Oracle Leaks (`agent-amp-002-verbose-error-oracle`)**
   - Unhandled exception handlers returning stack traces, SQL/Prisma/ORM parser errors, serde/Jackson field-mismatch messages, or template AST errors directly to unauthenticated callers (see also `oracle_error_leak.dl`).
   - **Impact:** Turns black-box fuzzing into a closed-loop compiler oracle for LLM-generated probe scripts.

3. **`AGENT-AMP-003` — Dynamic JWT/OIDC Algorithm Confusion, Unpinned `jku`/`x5u`, or Empty Secrets (`agent-amp-003-jwt-alg-confusion`)**
   - JWT/OAuth/OIDC verifiers accepting dynamic `alg` header selection (`alg: "none"`, RS256→HS256 confusion), unpinned `jku`/`x5u` URLs, disabled signature checks, or empty client secrets.
   - **Impact:** Primary privilege-escalation pivot once undocumented internal routes are enumerated.

4. **`AGENT-AMP-004` — Long-Lived Non-Expiring Tokens, CI `.env`/PAT Leaks & Missing Circuit Breakers (`agent-amp-004-long-lived-token-secret`)**
   - Non-expiring API tokens, hardcoded GitHub PATs / secrets, `Dockerfile` build layers copying `.env` or embedding PATs, or missing per-identity anomaly circuit breakers.
   - **Impact:** Enables multi-hour lateral movement across internal repos/APIs without triggering MFA or revocation.

5. **`AGENT-AMP-005` — Missing Per-IP / Per-Token Entropy & 404-Baseline Rate Limiting (`agent-amp-005-missing-404-rate-limit`)**
   - HTTP ingress, API routers, or reverse proxies lacking 404-probe rate limiting or explicitly exempting failed/4xx probes (`skipFailedRequests: true`, `limit_req off`, `rate_limit_enabled = False`).
   - **Impact:** Permits soft-404 baseline calibration (`/zzz-nonexistent-<rand>`) prior to 50-worker route fuzzing.

## 2. Verification & Proof Requirements (`p6` & `p10`)

- Static hits from `agentic-intrusion-detect` and derived tuples from `agentic-intrusion-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate dynamic exploit chains via `pytest` against live unmocked handlers (`audit-core pack-verify agentic_intrusion`) and verify non-tarpit negative receipts (`basanos.negative_receipt-v1`).
- Pair with `p10` `Phylax` runtime monitors (`phylax-block-web-adhoc-interpreters` Tetragon `TracingPolicy` and OTLP soft-404 burst cadence alerts).
