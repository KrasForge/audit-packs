from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
    run_fingerprinting_questions,
)

# ── helpers ────────────────────────────────────────────────────────────────

def _write_sol(tmp_path: Path, name: str, content: str) -> Path:
    """Write a .sol file in src/ and return its path."""
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    f = src / name
    f.write_text(content)
    return f


# ── Q5: Async boundary scanning ──────────────────────────────────────────


# ── Q15: Liveness / off-chain-actor dependencies ─────────────────────────


# ── Q13: Lifecycle scanning ──────────────────────────────────────────────


# ── Q14: Timing dependency scanning ─────────────────────────────────────


# ── Q16: Invariant derivation ───────────────────────────────────────────


# ── Q17: Error handling ─────────────────────────────────────────────────


# ── Q18: Encoding risks ─────────────────────────────────────────────────


# ── Gap detection ────────────────────────────────────────────────────────


# ── Q20: Attack surface summary ─────────────────────────────────────────


# ── Count answered ───────────────────────────────────────────────────────


# ── Full orchestration ──────────────────────────────────────────────────

class TestRunFingerprintingQuestions:


    def test_soroban_value_flows(self, tmp_path):
        """#1268: Soroban run emits attack_surface.valueFlows (cross-contract
        invokes + token ops) so the Phase 2 cross-contract-invoke boundary fires."""
        src = tmp_path / "contracts" / "vault" / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(
            "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
            "#[contractimpl]\n"
            "impl Vault {\n"
            "    pub fn pay(env: Env, from: Address, to: Address, amount: i128) {\n"
            "        let client = token::Client::new(&env, &to);\n"
            "        client.transfer(&from, &to, &amount);\n"
            "    }\n"
            "}\n"
        )
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={"framework": "soroban"},
            actors={}, value_flow={},
        )
        mechs = {vf["mechanism"] for vf in result.valueFlows}
        assert "cross-contract-invoke" in mechs
        assert "token-transfer" in mechs


# ── Regex refinement tests ────────────────────────────────────────────────


# ── Edge-case hardening ──────────────────────────────────────────────────


# ── #1766: regex-precedence, correlation & robustness fixes ───────────────


# ── Module structure ─────────────────────────────────────────────────────


# ── P1 review round 3 regressions ──────────────────────────────────────────


# ── the attack surface must count the calls a contract actually makes (#3311)

_SAFE_ERC20_BRIDGE = """
pragma solidity ^0.6.6;
contract Gravity {
    function submitBatch(address t, address to, uint256 a) public {
        IERC20(t).safeTransfer(to, a);
        IERC20(t).safeTransfer(msg.sender, a);
    }
    function submitLogicCall(address logic, bytes memory payload) public {
        Address.functionCall(logic, payload);
    }
    function sendToCosmos(address t, uint256 a) public {
        IERC20(t).safeTransferFrom(msg.sender, address(this), a);
    }
    function _internal(uint256 a) private returns (uint256) { return a; }
}
"""


# ── #3470 — a dispatch tag is not a lifecycle ─────────────────────────────
