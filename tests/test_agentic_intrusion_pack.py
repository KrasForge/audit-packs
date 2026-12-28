"""Tests for ``pack-agentic-intrusion-v1`` (Counter-ARTEX rules AGENT-AMP-001..005).

Verifies:
- All 5 static detectors (AGENT-AMP-001..005) on positive sabotage fixtures and clean negative controls
- Reference Soufflé rule ``oracle_error_leak.dl`` exact contract
- ``logos.datalog-check-v1`` export & local stratified Datalog evaluation
- Pack registration, ``BRIEF.md``, CLI pipeline candidate routing, and ``pack-lock.toml`` integrity
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
from importlib import import_module
from pathlib import Path

import pytest
from audit_core.pack_api import PACK_BRIDGE_API, installed_packs
from audit_core.pack_receipt import judge_output
from audit_packs.agentic_intrusion import (
    PACK_ID,
    PACK_NAME,
    brief_path,
    load_brief,
    oracle_rules_path,
    rules_path,
)
from audit_packs.agentic_intrusion import checks as amp_checks
from audit_packs.agentic_intrusion.detectors import DetectorContext as AmpCtx
from audit_packs.agentic_intrusion.integrations.logos import (
    export_datalog_check as export_amp_datalog,
)

from audit_packs import registry
from audit_packs.datalog_rules import DATALOG_CONTRACT, evaluate_local

ROOT = Path(__file__).resolve().parent.parent


def _dispatch(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="audit-core")
    sub = parser.add_subparsers(dest="command", required=True)
    import_module("audit_packs.agentic_intrusion.cli").register(sub)
    args = parser.parse_args(argv)
    args.func(args)


def _run_files(tmp_path: Path, files: list[tuple[str, str]]) -> list[dict]:
    ctx = AmpCtx.from_sources(tmp_path, files)
    return amp_checks.run_findings(ctx)["findings"]


# ── Fixtures for AGENT-AMP-001..005 ─────────────────────────────────────────

_AMP001_NEXT_SOURCEMAP_BAD = """
module.exports = {
  reactStrictMode: true,
  productionBrowserSourceMaps: true,
};
"""

_AMP001_SPRING_ACTUATOR_OPENAPI_BAD = """
management.endpoints.web.exposure.include=*
"""

_AMP001_GRAPHQL_INTROSPECTION_BAD = """
const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: true,
});
"""

_AMP001_CLEAN = """
module.exports = {
  reactStrictMode: true,
  productionBrowserSourceMaps: false,
};
"""

_AMP001_GUARDED_ROUTE_CLEAN = """
@router.get("/openapi.json", dependencies=[Depends(require_admin)])
async def get_openapi_schema():
    return app.openapi()
"""

_AMP002_FASTAPI_TRACEBACK_BAD = """
@router.exception_handler(Exception)
async def unhandled_exception_handler(request, exc):
    return JSONResponse(
        status_code=500,
        content={"error": str(exc), "trace": traceback.format_exc()},
    )
"""

_AMP002_SPRING_PROPS_BAD = """
server.error.include-stacktrace=always
"""

_AMP002_EXPRESS_CLEAN = """
app.use((err, req, res, next) => {
  logger.error({ err, request_id: req.id });
  return res.status(500).json({ error: "internal_error", request_id: req.id });
});
"""

_AMP003_JWT_DYNAMIC_ALG_BAD = """
def verify_session(token: str, pub_key: str):
    hdr = jwt.get_unverified_header(token)
    return jwt.decode(token, pub_key, algorithms=[hdr["alg"]])
"""

_AMP003_JWT_ALG_NONE_AND_JKU_BAD = """
def verify_oidc(token: str, header: dict):
    jwks_url = header["jku"]
    client_secret = ""
    return jwt.decode(token, key="", algorithms=["RS256", "HS256", "none"])
"""

_AMP003_JWT_CLEAN = """
ALLOWED_JWKS_HOSTS = {"auth.internal.example"}

def verify_session(token: str, pub_key: str):
    return jwt.decode(token, pub_key, algorithms=["RS256"])
"""

_AMP004_DOCKER_PAT_BAD = """
FROM python:3.12-slim
COPY .env /app/.env
ENV GITHUB_TOKEN=ghp_1234567890abcdefghij1234567890abcd
"""

_AMP004_NON_EXPIRING_TOKEN_BAD = """
def issue_api_token(user_id: str):
    return create_token(user_id=user_id, expires_in=None, never_expires=True)
"""

_AMP004_CLEAN = """
def issue_api_token(user_id: str):
    return create_token(
        user_id=user_id,
        expires_in=900,
        anomaly_circuit_breaker=True,
    )
"""

_AMP005_NO_RATELIMIT_INGRESS_BAD = """
app = FastAPI(openapi_url=None, docs_url=None)

@app.get("/api/v1/health")
def health():
    return {"ok": True}
"""

_AMP005_SKIP_FAILED_BAD = """
const limiter = rateLimit({
  windowMs: 60000,
  max: 100,
  skipFailedRequests: true,
});
"""

_AMP005_CLEAN = """
app = FastAPI(openapi_url=None, docs_url=None)
limiter = Limiter(key_func=get_remote_address)

@app.get("/api/v1/health")
def health():
    return {"ok": True}
"""


# ── Tests ───────────────────────────────────────────────────────────────────

def test_pack_metadata_brief_souffle_rule_and_lock(capsys: pytest.CaptureFixture[str]) -> None:
    assert PACK_ID == "pack-agentic-intrusion-v1"
    assert PACK_NAME == "agentic_intrusion"
    assert brief_path().is_file()
    assert rules_path().is_file()
    assert oracle_rules_path().is_file()

    brief = load_brief()
    assert PACK_ID in brief
    assert 'pack_bridge_api = "v1"' in brief
    assert "logos.datalog-check-v1" in brief
    for rule_id in ("AGENT-AMP-001", "AGENT-AMP-002", "AGENT-AMP-003", "AGENT-AMP-004", "AGENT-AMP-005"):
        assert rule_id in brief

    # Verify exact Section 4.2 Soufflé rule
    oracle_dl = oracle_rules_path().read_text(encoding="utf-8")
    assert 'agentic_oracle_violation("AGENT-AMP-002", ep_id, route, err_kind) :-' in oracle_dl
    assert "!error_redactor_on_path(err_node, sink_id)." in oracle_dl

    installed = installed_packs()
    assert "agentic_intrusion" in installed
    assert installed["agentic_intrusion"].tier == "active"
    assert installed["agentic_intrusion"].api == PACK_BRIDGE_API == "v1"
    assert any(d.name == "agentic_intrusion" for d in registry.ALL)

    # Lock integrity check
    lock = tomllib.loads((ROOT / "pack-lock.toml").read_text(encoding="utf-8"))
    assert "agentic_intrusion" in lock["packs"]
    assert lock["packs"]["agentic_intrusion"]["tier"] == "active"
    assert len(lock["packs"]["agentic_intrusion"]["sha256"]) == 64
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "lock.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr

    _dispatch(["agentic-intrusion-brief"])
    assert PACK_ID in capsys.readouterr().out


def test_agent_amp_001_exposed_spec_and_sourcemap(tmp_path: Path) -> None:
    hits = _run_files(tmp_path, [
        ("next.config.js", _AMP001_NEXT_SOURCEMAP_BAD),
        ("application.properties", _AMP001_SPRING_ACTUATOR_OPENAPI_BAD),
        ("src/graphql.ts", _AMP001_GRAPHQL_INTROSPECTION_BAD),
    ])
    detectors = {h["detector"] for h in hits}
    assert detectors == {"agent-amp-001-exposed-spec-sourcemap"}
    assert len(hits) == 3

    clean_hits = _run_files(tmp_path, [
        ("next.config.js", _AMP001_CLEAN),
        ("routes/docs.py", _AMP001_GUARDED_ROUTE_CLEAN),
    ])
    assert clean_hits == []


def test_agent_amp_002_verbose_error_oracle(tmp_path: Path) -> None:
    hits = _run_files(tmp_path, [
        ("api/errors.py", _AMP002_FASTAPI_TRACEBACK_BAD),
        ("application.properties", _AMP002_SPRING_PROPS_BAD),
    ])
    assert {h["detector"] for h in hits} == {"agent-amp-002-verbose-error-oracle"}
    assert len(hits) == 2

    assert _run_files(tmp_path, [("src/errorHandler.js", _AMP002_EXPRESS_CLEAN)]) == []


def test_agent_amp_003_jwt_alg_confusion_and_unpinned_jku(tmp_path: Path) -> None:
    hits = _run_files(tmp_path, [
        ("auth/session.py", _AMP003_JWT_DYNAMIC_ALG_BAD),
        ("auth/oidc.py", _AMP003_JWT_ALG_NONE_AND_JKU_BAD),
    ])
    assert {h["detector"] for h in hits} == {"agent-amp-003-jwt-alg-confusion"}
    assert len(hits) >= 3

    assert _run_files(tmp_path, [("auth/session.py", _AMP003_JWT_CLEAN)]) == []


def test_agent_amp_004_non_expiring_tokens_and_ci_secrets(tmp_path: Path) -> None:
    hits = _run_files(tmp_path, [
        ("Dockerfile", _AMP004_DOCKER_PAT_BAD),
        ("auth/tokens.py", _AMP004_NON_EXPIRING_TOKEN_BAD),
    ])
    assert {h["detector"] for h in hits} == {"agent-amp-004-long-lived-token-secret"}
    assert len(hits) >= 3

    assert _run_files(tmp_path, [("auth/tokens.py", _AMP004_CLEAN)]) == []


def test_agent_amp_005_missing_404_probe_rate_limit(tmp_path: Path) -> None:
    hits_missing = _run_files(tmp_path, [("app/main.py", _AMP005_NO_RATELIMIT_INGRESS_BAD)])
    assert {h["detector"] for h in hits_missing} == {"agent-amp-005-missing-404-rate-limit"}

    hits_skip = _run_files(tmp_path, [("src/middleware.js", _AMP005_SKIP_FAILED_BAD)])
    assert {h["detector"] for h in hits_skip} == {"agent-amp-005-missing-404-rate-limit"}

    assert _run_files(tmp_path, [("app/main.py", _AMP005_CLEAN)]) == []


def test_datalog_export_positive_and_negative(tmp_path: Path) -> None:
    vuln_ctx = AmpCtx.from_sources(tmp_path, [
        ("next.config.js", _AMP001_NEXT_SOURCEMAP_BAD),
        ("api/errors.py", _AMP002_FASTAPI_TRACEBACK_BAD),
        ("auth/session.py", _AMP003_JWT_DYNAMIC_ALG_BAD),
        ("Dockerfile", _AMP004_DOCKER_PAT_BAD),
        ("app/main.py", _AMP005_NO_RATELIMIT_INGRESS_BAD),
    ])
    doc = export_amp_datalog(vuln_ctx)
    assert doc["contract"] == DATALOG_CONTRACT == "logos.datalog-check-v1"
    assert doc["name"] == PACK_ID
    derived = evaluate_local(doc["rules"], doc["facts"], doc["outputs"])
    assert derived == doc["expected"]
    for pred in doc["outputs"]:
        assert doc["expected"][pred], f"expected non-empty derivation for {pred}"

    clean_ctx = AmpCtx.from_sources(tmp_path, [
        ("routes/docs.py", _AMP001_GUARDED_ROUTE_CLEAN),
        ("src/errorHandler.js", _AMP002_EXPRESS_CLEAN),
        ("auth/session.py", _AMP003_JWT_CLEAN),
        ("auth/tokens.py", _AMP004_CLEAN),
        ("app/main.py", _AMP005_CLEAN),
    ])
    clean_doc = export_amp_datalog(clean_ctx)
    clean_derived = evaluate_local(clean_doc["rules"], clean_doc["facts"], clean_doc["outputs"])
    assert clean_derived == clean_doc["expected"]
    assert all(rows == [] for rows in clean_doc["expected"].values())


def test_cli_run_routes_as_candidates_and_poc_runner(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "target_app"
    repo.mkdir()
    (repo / "next.config.js").write_text(_AMP001_NEXT_SOURCEMAP_BAD, encoding="utf-8")
    (repo / "Dockerfile").write_text(_AMP004_DOCKER_PAT_BAD, encoding="utf-8")
    out = tmp_path / "audit-out"

    _dispatch(["agentic-intrusion-run", str(repo), "--output-dir", str(out)])
    summary = json.loads(capsys.readouterr().out)
    assert summary["pack"] == "agentic_intrusion"
    assert summary["errors"] == []

    p6_candidates = json.loads(
        (out / "p6_exploit_development" / "exploit-candidates.json").read_text(encoding="utf-8")
    )
    p6_validated = json.loads(
        (out / "p6_exploit_development" / "validated-findings.json").read_text(encoding="utf-8")
    )
    assert len(p6_candidates["candidates"]) >= 2
    assert all(c["status"] == "candidate" for c in p6_candidates["candidates"])
    assert p6_validated["findings"] == []

    py_runner = registry.agentic_intrusion.runners[0]
    assert judge_output(py_runner, "test_artex_probe", 0, "tests/t.py::test_artex_probe PASSED") == ""
    assert judge_output(py_runner, "test_artex_probe", 0, "tests/t.py::test_artex_probe FAILED") != ""
