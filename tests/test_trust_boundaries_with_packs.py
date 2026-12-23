"""Tests for Phase 2.1.1 — Trust Boundary Identification."""

from __future__ import annotations

from audit_core.phases.p2_threat_modeling.trust_boundaries import (
    run_trust_boundaries,
)

# ── helpers ─────────────────────────────────────────────────────────────────

def _actors(actors_list=None, trust_boundaries=None, auth_model=""):
    return {
        "actors": actors_list or [],
        "trustBoundaries": trust_boundaries or [],
        "authModel": auth_model,
    }


def _fingerprint(upgrade="", composition="", ercs=None):
    return {
        "upgradeModel": upgrade,
        "compositionModel": composition,
        "ercsDetected": ercs or [],
    }


def _attack_surface(deps=None, async_boundaries=None):
    return {
        "dependencies": deps or [],
        "asyncBoundaries": async_boundaries or [],
    }


def _soroban_fingerprint(
    upgrade="",
    composition="",
    ercs=None,
    unusual=None,
    storage=None,
    panic=0,
    unwrap=0,
):
    # NB: no "framework" key — framework lives on Environment, not Fingerprint;
    # the Soroban path is driven by environment={"framework": "soroban"}. (#962)
    return {
        "upgradeModel": upgrade,
        "compositionModel": composition,
        "ercsDetected": ercs or [],
        "unusualPatterns": unusual or [],
        "storagePatterns": storage or {},
        "panicCount": panic,
        "unwrapCount": unwrap,
    }


_SOROBAN_ENV = {"framework": "soroban"}


# ── _boundaries_from_actors ────────────────────────────────────────────────


# ── _boundaries_from_fingerprint ───────────────────────────────────────────


# ── _boundaries_from_attack_surface ────────────────────────────────────────


# ── _dedup_boundaries ──────────────────────────────────────────────────────


# ── orchestrator ────────────────────────────────────────────────────────────


# ── Soroban boundaries ─────────────────────────────────────────────────────


# ── #1842: null-handling on foreign / malformed JSON ────────────────────────


# ── CLI ────────────────────────────────────────────────────────────────────


# ── #1268: p1 producers → p2 boundaries (previously-dead Soroban path) ────────

class TestSorobanP1ToP2Integration:
    """The five p1 Soroban signals (storagePatterns / panicCount / unwrapCount /
    missingAuthFunctions / valueFlows) were never produced, so the Soroban trust
    boundaries could never fire. Drive the real p1 producers on a Soroban fixture
    and assert the corresponding boundaries now fire; an EVM target stays quiet.
    """

    _SOROBAN_LIB = (
        "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
        "#[contract]\n"
        "pub struct Vault;\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn init(env: Env, admin: Address) {\n"
        "        env.storage().instance().set(&admin, &0i128);\n"
        "    }\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        let bal: i128 = env.storage().persistent().get(&from).unwrap();\n"
        "        env.storage().persistent().set(&from, &(bal + amount));\n"
        "        env.storage().temporary().set(&from, &amount);\n"
        "    }\n"
        "    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {\n"
        "        from.require_auth();\n"
        "        let client = token::Client::new(&env, &to);\n"
        "        client.transfer(&from, &to, &amount);\n"
        "        if amount < 0 { panic!(\"neg\"); }\n"
        "    }\n"
        "}\n"
    )

    def _run_p1(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.control_plane_scan import (
            run_control_plane_scan,
        )
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            run_fingerprinting_questions,
        )
        from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

        src = tmp_path / "contracts" / "vault" / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(self._SOROBAN_LIB)

        env = {"framework": "soroban"}
        fp = run_surface_scan(tmp_path, {}, env, skip_tools=True).to_dict()
        fp["framework"] = "soroban"  # framework lives on environment.json
        actors = run_control_plane_scan(
            tmp_path, {}, fp, env, skip_tools=True,
        ).to_dict()
        attack = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint=fp, actors=actors, value_flow={},
        ).to_dict()
        return fp, actors, attack, env

    def test_soroban_boundaries_fire_from_real_p1(self, tmp_path):
        fp, actors, attack, env = self._run_p1(tmp_path)

        # p1 populated the previously-phantom fields
        assert fp["storagePatterns"].get("persistent", 0) > 0
        assert fp["panicCount"] + fp["unwrapCount"] > 0
        assert actors["missingAuthFunctions"]
        assert any(
            "invoke" in vf["mechanism"] for vf in attack["valueFlows"]
        )

        tm = run_trust_boundaries(tmp_path, actors, fp, attack, {}, environment=env)
        names = {b.name for b in tm.trustBoundaries}
        assert "Ledger storage to TTL expiry" in names
        assert "User input to panic/unwrap DoS" in names
        assert "Public function without require_auth" in names
        assert "Cross-contract invoke boundary" in names

    def test_evm_target_stays_quiet(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Vault { function f() external {} }\n"
        )
        from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan
        fp = run_surface_scan(tmp_path, {}, {"framework": "foundry"}, skip_tools=True).to_dict()
        assert fp["storagePatterns"] == {}
        assert fp["panicCount"] == 0 and fp["unwrapCount"] == 0

        tm = run_trust_boundaries(
            tmp_path, {"authModel": "onlyOwner"}, fp, {}, {},
            environment={"framework": "foundry"},
        )
        names = {b.name for b in tm.trustBoundaries}
        assert not any(
            n in names for n in (
                "Ledger storage to TTL expiry",
                "User input to panic/unwrap DoS",
                "Public function without require_auth",
                "Cross-contract invoke boundary",
            )
        )


# ── #2499 / #2533: preserve-tuple and name-collision merge ──────────────────


# ── a devDependency is not a runtime trust boundary (#3313) ────────────────
