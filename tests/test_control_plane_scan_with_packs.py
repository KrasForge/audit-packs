"""Tests for Phase 1.2.2 — Control-Plane Scan."""

from __future__ import annotations

from audit_core.models import Actors
from audit_core.phases.p1_fingerprinting.control_plane_scan import (
    run_control_plane_scan,
)

# ── regex tests ─────────────────────────────────────────────────────────────


# ── per-file scan tests ────────────────────────────────────────────────────


# ── actor building tests ────────────────────────────────────────────────────


# ── auth model tests ────────────────────────────────────────────────────────


# ── trust boundary tests ───────────────────────────────────────────────────


# ── full orchestration test ─────────────────────────────────────────────────


# ── 2.6 role misconfiguration tests ────────────────────────────────────────


# ── 2.7 timelock bypass tests ──────────────────────────────────────────────


# ── 2.8 ecrecover zero-address tests ──────────────────────────────────────


def test_run_control_plane_scan_soroban_missing_auth(tmp_path):
    """#1268: Soroban control-plane scan reports #[contractimpl] functions that
    mutate state without require_auth, so the Phase 2 missing-require_auth trust
    boundary can fire."""
    src = tmp_path / "contracts" / "vault" / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(
        "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
        "#[contract]\n"
        "pub struct Vault;\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        env.storage().persistent().set(&from, &amount);\n"
        "    }\n"
        "    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {\n"
        "        from.require_auth();\n"
        "        let c = token::Client::new(&env, &to);\n"
        "        c.transfer(&from, &to, &amount);\n"
        "    }\n"
        "    pub fn balance(env: Env, id: Address) -> i128 {\n"
        "        env.storage().persistent().get(&id).unwrap_or(0)\n"
        "    }\n"
        "}\n"
    )
    result = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={},
        environment={"framework": "soroban"}, skip_tools=True,
    )
    assert isinstance(result, Actors)
    assert "require_auth" in result.authModel.lower()
    assert "deposit" in result.missingAuthFunctions
    # gated + read-only functions must not be flagged
    assert "withdraw" not in result.missingAuthFunctions
    assert "balance" not in result.missingAuthFunctions


# ── #1778: whenNotPaused-only / project-specific-modifier setters ───────────


# ── #1778: null / malformed scope actors ───────────────────────────────────


# ── #1778: ROLE_DEF_PATTERN visibility / ordering ──────────────────────────


# ── #1778: pause detection by prefix/substring ─────────────────────────────


# ── #1778: unused signals surfaced as boundaries; dead CREATE2 block ────────


# ── #1778: collectors prune excluded dirs / don't follow symlink cycles ─────


# ── #1778: Soroban routing by substring + shared source field ──────────────
