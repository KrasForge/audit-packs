"""Tests for Phase 1.2.1 — Surface Scan."""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.surface_scan import (
    run_surface_scan,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── source root detection ──────────────────────────────────────────────────


# ── file classification ────────────────────────────────────────────────────


# ── nSLOC counting ─────────────────────────────────────────────────────────


# ── content scan ────────────────────────────────────────────────────────────


# ── full orchestration ──────────────────────────────────────────────────────


# ── Soroban / Rust support ─────────────────────────────────────────────────


def test_run_surface_scan_soroban_signals(tmp_path: Path) -> None:
    """#1268: Soroban surface scan emits storagePatterns / panic / unwrap counts."""
    _write(
        tmp_path / "contracts" / "vault" / "src" / "lib.rs",
        "use soroban_sdk::{contract, contractimpl, Address, Env};\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        let bal: i128 = env.storage().persistent().get(&from).unwrap();\n"
        "        env.storage().persistent().set(&from, &(bal + amount));\n"
        "        env.storage().temporary().set(&from, &amount);\n"
        "        if amount < 0 { panic!(\"neg\"); }\n"
        "    }\n"
        "}\n"
    )
    env = {"framework": "soroban"}
    fp = run_surface_scan(tmp_path, {}, env, skip_tools=True)
    assert fp.storagePatterns == {"persistent": 2, "temporary": 1}
    assert fp.panicCount == 1
    assert fp.unwrapCount == 1


# ── scope filter / denominator consistency (#1806) ──────────────────────────


# ── explicit-null upstream JSON robustness (#1806) ──────────────────────────


# ── dependency test files not counted as project tests (#1806) ──────────────


# ── Phase 1 review: surface-scan regressions ───────────────────────────────


# ── p1 surface-scan review round (#3167, #3193, #3195, #3197, #3198, #3200,
#    #3257) ──────────────────────────────────────────────────────────────────


# ── category inference reads code, not prose (#3311) ───────────────────────


# ── bytecode-tier coverage is stated, not implied (#3311) ──────────────────


# ── solidity-code-metrics (#3382) ────────────────────────────────────────────

_METRICS_REPORT = """
| Type | File   | Logic Contracts | Interfaces | Lines | nLines | nSLOC | Comment Lines | Complex. Score | Capabilities |
| ---- | ------ | --------------- | ---------- | ----- | ------ | ----- | ------------- | -------------- | ------------ |
| 📝 | A.sol | 1 | **** | 2 | 2 | 2 | **** | 4 | **** |
| 📝 | **Totals** | **3** | **1** | **210**  | **200** | **150** | **40** | **97** | **** |
"""


# ── one generic line counter per run (#3392) ─────────────────────────────────


# ── scope.json outranks the path-segment classifier (#3499) ────────────────

#: A real contract that happens to live under `test/`. Every signal the
#: fingerprint measures is present: assembly, a role modifier, an ERC surface.
_TEST_ROOTED = """\
pragma solidity ^0.8.0;

contract A {
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner); _; }

    function totalSupply() external view returns (uint256) { return 0; }
    function transfer(address to, uint256 amount) external returns (bool) {
        return true;
    }
    function balanceOf(address who) external view returns (uint256) {
        return 0;
    }

    function sweep() external onlyOwner {
        assembly { sstore(0, 1) }
    }
}
"""
