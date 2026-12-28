"""Every pack exposes the same skeleton and ``skeleton.md`` format parity (AUDIT-209)."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from importlib import import_module, metadata
from pathlib import Path

import pytest
from audit_core.pack_api import (
    ACTIVE_PACKS,
    COLD_PACKS,
    ENTRY_POINT_GROUP,
    PACK_BRIDGE_API,
    installed_packs,
)
from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton as core_run_skeleton
from audit_core.render import render as core_render

from audit_packs import registry
from audit_packs.skeleton import PACK_SUFFIXES, render_skeleton_md

ROOT = Path(__file__).resolve().parent.parent
MODULES = ("artefacts", "cli", "detectors", "exploit", "findings", "fingerprint",
           "source", "taxonomy", "threat_model", "toolspec")
PACKAGES = ("checks", "dynamic", "integrations")
PACKS = [d.name for d in registry.ALL]
ACTIVE_PACK_NAMES: tuple[str, ...] = tuple(
    d.name for d in registry.ALL if d.tier == "active"
)

# Representative brace-language fixtures for every active pack. Each fixture
# exercises pack-specific syntax (lifetimes, fixed-size arrays, short strings,
# nested block comments, Move modules, Circom signals) and has a multi-line body
# that must be elided in ``skeleton.md``.
_ACTIVE_FIXTURES: dict[str, dict[str, object]] = {
    "solana": {
        "cmd": "solana-fingerprint",
        "rel_path": "src/lib.rs",
        "noise_rel": "target/generated.rs",
        "source": '''use anchor_lang::prelude::*;

declare_id!("Vau1t1111111111111111111111111111111111111");

/* disabled
   /* nested note */
fn dead_backdoor(ctx: Context<Deposit>) -> Result<()> { transfer_all(ctx); Ok(()) }
*/

/// Vault program.
#[program]
pub mod vault {
    /// Deposit into the vault.
    pub fn deposit(ctx: Context<Deposit>, amount: u64, tag: [u8; 32]) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        require!(amount > 0, ErrorCode::Zero);
        v.total = v.total.checked_add(amount).unwrap();
        v.last_tag = tag;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub signer: Signer<'info>,
}
''',
        "must_keep": [
            "pub mod vault {",
            "pub fn deposit(ctx: Context<Deposit>, amount: u64, tag: [u8; 32]) -> Result<()> { /* 5 lines */ }",
            "pub struct Deposit<'info> {",
            "pub vault: Account<'info, Vault>,",
        ],
        "must_elide": [
            "v.total = v.total.checked_add(amount).unwrap();",
            "v.last_tag = tag;",
        ],
    },
    "cairo": {
        "cmd": "cairo-fingerprint",
        "rel_path": "src/vault.cairo",
        "noise_rel": "tests/vault_test.cairo",
        "source": '''#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        owner: felt252,
        total: u256,
    }

    #[external(v0)]
    fn deposit(ref self: ContractState, amount: u256) {
        let err = 'not } owner';
        assert(amount > 0, err);
        let cur = self.total.read();
        self.total.write(cur + amount);
    }

    fn get_total(self: @ContractState) -> u256 {
        self.total.read()
    }
}
''',
        "must_keep": [
            "mod Vault {",
            "struct Storage {",
            "fn deposit(ref self: ContractState, amount: u256) { /* 4 lines */ }",
            "fn get_total(self: @ContractState) -> u256 { /* 1 lines */ }",
        ],
        "must_elide": [
            "self.total.write(cur + amount);",
            "let err = 'not } owner';",
        ],
    },
    "move": {
        "cmd": "move-fingerprint",
        "rel_path": "sources/vault.move",
        "noise_rel": "tests/vault_tests.move",
        "source": '''module 0x1::vault {
    struct Coin has key { value: u64 }

    public fun value(c: &Coin): u64 { c.value }

    public entry fun mint(account: &signer, amount: u64) {
        let checked = amount + 0;
        let c = Coin { value: checked };
        move_to(account, c);
    }
}
''',
        "must_keep": [
            "module 0x1::vault {",
            "struct Coin has key { value: u64 }",
            "public fun value(c: &Coin): u64 { /* … */ }",
            "public entry fun mint(account: &signer, amount: u64) { /* 3 lines */ }",
        ],
        "must_elide": [
            "move_to(account, c);",
            "let checked = amount + 0;",
        ],
    },
    "circom": {
        "cmd": "circom-fingerprint",
        "rel_path": "circuits/withdraw.circom",
        "noise_rel": "mocks/fake.circom",
        "source": '''pragma circom 2.1.6;

template Withdraw(levels) {
    signal input root;
    signal input secret;
    signal output nullifierHash;
    // signal fake_comment_signal;
    var acc = secret * secret;
    nullifierHash <== acc + root;
    acc === secret * secret;
}

function square(x) {
    var y = x * x;
    return y;
}

component main { public [root] } = Withdraw(20);
''',
        "must_keep": [
            "template Withdraw(levels) {",
            "signal input root;",
            "signal input secret;",
            "signal output nullifierHash;",
            "/* 4 more lines */",
            "function square(x) { /* 2 lines */ }",
            "component main { public [root] } = Withdraw(20);",
        ],
        "must_elide": [
            "var acc = secret * secret;",
            "nullifierHash <== acc + root;",
            "fake_comment_signal",
            "var y = x * x;",
        ],
    },
    "cosmwasm": {
        "cmd": "cosmwasm-fingerprint",
        "rel_path": "src/contract.rs",
        "noise_rel": "target/debug.rs",
        "source": '''use cosmwasm_std::{entry_point, DepsMut, Env, MessageInfo, Response, StdResult};

pub enum ExecuteMsg {
    Deposit { amount: u128 },
    Withdraw { amount: u128 },
}

#[entry_point]
pub fn execute(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    msg: ExecuteMsg,
) -> StdResult<Response> {
    let sender = info.sender.clone();
    let _ = (deps, env, sender, msg);
    Ok(Response::new().add_attribute("action", "execute"))
}
''',
        "must_keep": [
            "pub enum ExecuteMsg {",
            "pub fn execute(",
            ") -> StdResult<Response> { /* 3 lines */ }",
        ],
        "must_elide": [
            "let sender = info.sender.clone();",
            'Response::new().add_attribute("action", "execute")',
        ],
    },
    "soroban": {
        "cmd": "soroban-fingerprint",
        "rel_path": "src/lib.rs",
        "noise_rel": "target/release.rs",
        "source": '''use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) -> i128 {
        to.require_auth();
        let fee = amount / 100;
        let payout = amount - fee;
        env.events().publish(("withdraw",), payout);
        payout
    }
}
''',
        "must_keep": [
            "pub struct Vault;",
            "pub fn withdraw(env: Env, to: Address, amount: i128) -> i128 { /* 5 lines */ }",
        ],
        "must_elide": [
            "to.require_auth();",
            "let payout = amount - fee;",
        ],
    },
    "stylus": {
        "cmd": "stylus-fingerprint",
        "rel_path": "src/lib.rs",
        "noise_rel": "target/wasm.rs",
        "source": '''use stylus_sdk::prelude::*;

#[entrypoint]
pub struct Vault {
    pub total: u64,
}

#[public]
impl Vault {
    pub fn deposit(&mut self, amount: u64) -> Result<u64, Vec<u8>> {
        let next = self.total.checked_add(amount).ok_or_else(Vec::new)?;
        self.total = next;
        Ok(next)
    }
}
''',
        "must_keep": [
            "pub struct Vault {",
            "pub fn deposit(&mut self, amount: u64) -> Result<u64, Vec<u8>> { /* 3 lines */ }",
        ],
        "must_elide": [
            "self.total = next;",
            "Ok(next)",
        ],
    },
    "rust_wasm": {
        "cmd": "rust-wasm-fingerprint",
        "rel_path": "src/lib.rs",
        "noise_rel": "tests/integration.rs",
        "source": '''pub struct Ledger {
    pub supply: u64,
}

#[no_mangle]
pub extern "C" fn transfer(from: u32, to: u32, amount: u64) -> i32 {
    let checked = amount.saturating_sub(1);
    let _ = (from, to, checked);
    if checked == 0 {
        return -1;
    }
    0
}
''',
        "must_keep": [
            "pub struct Ledger {",
            'pub extern "C" fn transfer(from: u32, to: u32, amount: u64) -> i32 { /* 6 lines */ }',
        ],
        "must_elide": [
            "let checked = amount.saturating_sub(1);",
            "return -1;",
        ],
    },
    "interop": {
        "cmd": "interop-fingerprint",
        "rel_path": "src/Composer.sol",
        "noise_rel": "test/Composer.t.sol",
        "source": '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract TrustedComposer {
    address public immutable endpoint;
    address public immutable trustedOApp;

    function lzCompose(
        address _from,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) external payable {
        require(msg.sender == endpoint, "not endpoint");
        require(_from == trustedOApp, "not trusted oapp");
        uint256 len = _message.length + _extraData.length;
        require(len > 0 && _guid != bytes32(0) && _executor != address(0));
    }
}
''',
        "must_keep": [
            "contract TrustedComposer {",
            "function lzCompose(",
            ") external payable { /* 4 lines */ }",
        ],
        "must_elide": [
            'require(msg.sender == endpoint, "not endpoint");',
            'require(_from == trustedOApp, "not trusted oapp");',
        ],
    },
    "eip7702_hooks": {
        "cmd": "eip7702-hooks-fingerprint",
        "rel_path": "src/SafeHook.sol",
        "noise_rel": "test/SafeHook.t.sol",
        "source": '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract SafeHook {
    address public immutable poolManager;
    uint256 public swapCount;

    function beforeSwap(address sender, uint256 amount) external returns (bytes4) {
        require(msg.sender == poolManager, "not pool manager");
        require(sender != address(0) && amount > 0, "bad input");
        swapCount += 1;
        return this.beforeSwap.selector;
    }
}
''',
        "must_keep": [
            "contract SafeHook {",
            "function beforeSwap(address sender, uint256 amount) external returns (bytes4) { /* 4 lines */ }",
        ],
        "must_elide": [
            'require(msg.sender == poolManager, "not pool manager");',
            "swapCount += 1;",
        ],
    },
    "agentic_rails": {
        "cmd": "agentic-rails-fingerprint",
        "rel_path": "src/AgentRegistry.sol",
        "noise_rel": "test/AgentRegistry.t.sol",
        "source": '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract IdentityRegistry {
    mapping(uint256 => string) public agentURIs;
    mapping(uint256 => bytes32) public metadataHashes;

    function registerAgent(uint256 agentId, string calldata uri, bytes32 metadataHash) external {
        require(metadataHash != bytes32(0), "missing hash");
        agentURIs[agentId] = uri;
        metadataHashes[agentId] = metadataHash;
    }
}
''',
        "must_keep": [
            "contract IdentityRegistry {",
            "function registerAgent(uint256 agentId, string calldata uri, bytes32 metadataHash) external { /* 3 lines */ }",
        ],
        "must_elide": [
            'require(metadataHash != bytes32(0), "missing hash");',
            "agentURIs[agentId] = uri;",
        ],
    },
    "memory_concurrency": {
        "cmd": "memory-concurrency-fingerprint",
        "rel_path": "src/wal.rs",
        "noise_rel": "target/wal.rs",
        "source": '''use std::fs::File;
use std::io::Write;

pub struct CheckpointLog {
    pub epoch: u64,
}

impl CheckpointLog {
    pub fn commit(&mut self, file: &mut File, data: &[u8]) -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        self.epoch += 1;
        Ok(())
    }
}
''',
        "must_keep": [
            "pub struct CheckpointLog {",
            "pub fn commit(&mut self, file: &mut File, data: &[u8]) -> std::io::Result<()> { /* 4 lines */ }",
        ],
        "must_elide": [
            "file.write_all(data)?;",
            "self.epoch += 1;",
        ],
    },
    "mcp_agentic_rails": {
        "cmd": "mcp-agentic-rails-fingerprint",
        "rel_path": "src/ToolGate.sol",
        "noise_rel": "test/ToolGate.t.sol",
        "source": '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract McpToolGate {
    mapping(bytes32 => bool) public allowedScopes;

    function executeTool(bytes32 scope, uint256 maxBytes) external view returns (bool) {
        require(allowedScopes[scope], "denied");
        require(maxBytes <= 2048, "spill overflow");
        return true;
    }
}
''',
        "must_keep": [
            "contract McpToolGate {",
            "function executeTool(bytes32 scope, uint256 maxBytes) external view returns (bool) { /* 3 lines */ }",
        ],
        "must_elide": [
            'require(allowedScopes[scope], "denied");',
            'require(maxBytes <= 2048, "spill overflow");',
        ],
    },
    "multitenant_rls_authz": {
        "cmd": "multitenant-rls-authz-fingerprint",
        "rel_path": "src/repo.rs",
        "noise_rel": "tests/repo_test.rs",
        "source": '''pub struct TenantRepo {
    pub tenant_id: u64,
}

impl TenantRepo {
    pub fn fetch_record(&self, id: u64) -> Option<u64> {
        let scoped = self.tenant_id;
        let combined = scoped + id;
        Some(combined)
    }
}
''',
        "must_keep": [
            "pub struct TenantRepo {",
            "pub fn fetch_record(&self, id: u64) -> Option<u64> { /* 3 lines */ }",
        ],
        "must_elide": [
            "let scoped = self.tenant_id;",
            "Some(combined)",
        ],
    },
    "k8s_cilium_zero_trust": {
        "cmd": "k8s-cilium-zero-trust-fingerprint",
        "rel_path": "src/policy.rs",
        "noise_rel": "target/policy.rs",
        "source": '''pub struct EgressPolicy {
    pub port: u16,
}

impl EgressPolicy {
    pub fn allow_fqdn(&self, host: &str) -> bool {
        let non_empty = !host.is_empty();
        let valid_port = self.port == 443;
        non_empty && valid_port
    }
}
''',
        "must_keep": [
            "pub struct EgressPolicy {",
            "pub fn allow_fqdn(&self, host: &str) -> bool { /* 3 lines */ }",
        ],
        "must_elide": [
            "let non_empty = !host.is_empty();",
            "non_empty && valid_port",
        ],
    },
    "supply_chain_hooks": {
        "cmd": "supply-chain-hooks-fingerprint",
        "rel_path": "src/hook.rs",
        "noise_rel": "target/hook.rs",
        "source": '''pub struct BuildManifest {
    pub version: u32,
}

pub fn rerun_if_changed(path: &str) -> usize {
    let prefix = "cargo:rerun-if-changed=";
    let total = prefix.len() + path.len();
    total
}
''',
        "must_keep": [
            "pub struct BuildManifest {",
            "pub fn rerun_if_changed(path: &str) -> usize { /* 3 lines */ }",
        ],
        "must_elide": [
            'let prefix = "cargo:rerun-if-changed=";',
            "let total = prefix.len() + path.len();",
        ],
    },
    "agentic_intrusion": {
        "cmd": "agentic-intrusion-fingerprint",
        "rel_path": "src/gateway.rs",
        "noise_rel": "target/gateway.rs",
        "source": '''pub struct RateGuard {
    pub max_404_burst: u32,
}

impl RateGuard {
    pub fn allow_probe(&self, misses: u32) -> bool {
        let within_cap = misses < self.max_404_burst;
        let non_zero = self.max_404_burst > 0;
        within_cap && non_zero
    }
}
''',
        "must_keep": [
            "pub struct RateGuard {",
            "pub fn allow_probe(&self, misses: u32) -> bool { /* 3 lines */ }",
        ],
        "must_elide": [
            "let within_cap = misses < self.max_404_burst;",
            "within_cap && non_zero",
        ],
    },
}


def _dispatch_pack(pack: str, argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="audit-core")
    sub = parser.add_subparsers(dest="command", required=True)
    import_module(f"audit_packs.{pack}.cli").register(sub)
    args = parser.parse_args(argv)
    args.func(args)


def _write_fixture_repo(tmp_path: Path, pack: str) -> Path:
    spec = _ACTIVE_FIXTURES[pack]
    repo = tmp_path / f"{pack}_repo"
    src_path = repo / str(spec["rel_path"])
    src_path.parent.mkdir(parents=True, exist_ok=True)
    src_path.write_text(str(spec["source"]), encoding="utf-8")
    noise_path = repo / str(spec["noise_rel"])
    noise_path.parent.mkdir(parents=True, exist_ok=True)
    noise_path.write_text(str(spec["source"]), encoding="utf-8")
    return repo


def test_the_tree_the_registry_and_core_agree() -> None:
    on_disk = {t: {p.name for p in (ROOT / t).iterdir() if (p / "__init__.py").is_file()}
               for t in ("active", "cold")}
    assert set(ACTIVE_PACKS) <= on_disk["active"]
    assert on_disk["cold"] == set(COLD_PACKS)
    assert {(d.name, d.tier) for d in registry.ALL} == {
        (name, tier) for tier, names in on_disk.items() for name in names}
    assert {e.name for e in metadata.entry_points(group=ENTRY_POINT_GROUP)} == set(PACKS)
    assert set(installed_packs()) == set(PACKS)


def test_the_lock_is_current_and_pins_the_bridge_contract() -> None:
    lock = tomllib.loads((ROOT / "pack-lock.toml").read_text())
    assert lock["pack_bridge_api"] == PACK_BRIDGE_API == "v1"
    assert set(lock["packs"]) == set(PACKS)
    done = subprocess.run([sys.executable, ROOT / "scripts" / "lock.py", "--check"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("name", PACKS)
def test_skeleton(name: str) -> None:
    for module in MODULES:
        import_module(f"audit_packs.{name}.{module}")
    for package in PACKAGES:
        assert hasattr(import_module(f"audit_packs.{name}.{package}"), "__path__")
    artefacts = import_module(f"audit_packs.{name}.artefacts")
    assert "findings.json" in artefacts.ARTEFACTS
    assert (artefacts.templates_root() / "findings.json").is_file()
    assert callable(import_module(f"audit_packs.{name}.cli").register)
    assert callable(import_module(f"audit_packs.{name}.detectors").all_detectors)


@pytest.mark.parametrize("desc", registry.ALL, ids=lambda d: d.name)
def test_every_pack_can_earn_a_receipt(desc) -> None:
    assert any(r.kind == "dynamic" for r in desc.runners)
    for runner in desc.runners:
        assert any("{test}" in a for a in runner.argv), "a runner must select one test"
        for pattern in (runner.passed, runner.executed):
            assert "{test}" in pattern, "a pattern that names no test proves nothing"
            re.compile(pattern.replace("{test}", "poc"))


def test_every_active_pack_has_skeleton_fixture_and_suffixes() -> None:
    assert set(_ACTIVE_FIXTURES) == set(ACTIVE_PACK_NAMES)
    for pack in ACTIVE_PACK_NAMES:
        assert PACK_SUFFIXES.get(pack), f"{pack} missing PACK_SUFFIXES entry"


@pytest.mark.parametrize("pack", ACTIVE_PACK_NAMES)
def test_active_pack_fingerprint_skeleton_flag_emits_compact_md(
    pack: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    spec = _ACTIVE_FIXTURES[pack]
    repo = _write_fixture_repo(tmp_path, pack)
    out = tmp_path / "out"

    _dispatch_pack(pack, [str(spec["cmd"]), str(repo), "--output-dir", str(out), "--skeleton"])
    stdout_payload = json.loads(capsys.readouterr().out)

    pack_out = out / pack
    fp_path = pack_out / "fingerprint.json"
    sk_json_path = pack_out / "skeleton.json"
    sk_md_path = pack_out / "skeleton.md"

    assert fp_path.is_file()
    assert sk_json_path.is_file()
    assert sk_md_path.is_file()

    assert Path(stdout_payload["skeleton"]["path"]) == sk_md_path.resolve()
    totals = stdout_payload["skeleton"]["totals"]
    assert totals["files"] == 1
    assert totals["skeletonLines"] < totals["originalLines"]
    assert totals["reductionPct"] > 0

    md = sk_md_path.read_text(encoding="utf-8")
    assert md.startswith("# Source skeleton: 1 file(s), ")
    assert f"// ── {spec['rel_path']} " in md
    assert str(spec["noise_rel"]) not in md

    for expected in spec["must_keep"]:  # type: ignore[union-attr]
        assert expected in md, f"{pack}: missing expected signature/decl {expected!r}"
    for hidden in spec["must_elide"]:  # type: ignore[union-attr]
        assert hidden not in md, f"{pack}: body line leaked into skeleton.md: {hidden!r}"


@pytest.mark.parametrize("pack", ACTIVE_PACK_NAMES)
def test_active_pack_skeleton_md_parity_with_audit_core(
    pack: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """Pack ``skeleton.md`` and ``skeleton.json`` match ``audit-core`` byte-for-byte."""
    spec = _ACTIVE_FIXTURES[pack]
    repo = _write_fixture_repo(tmp_path, pack)
    out = tmp_path / "out"

    _dispatch_pack(pack, [str(spec["cmd"]), str(repo), "--output-dir", str(out), "--skeleton"])
    capsys.readouterr()

    pack_json = json.loads((out / pack / "skeleton.json").read_text(encoding="utf-8"))
    pack_md = (out / pack / "skeleton.md").read_text(encoding="utf-8")

    core_json = core_run_skeleton(repo)
    core_md = core_render("skeleton.json", core_json)

    assert pack_json == core_json
    assert render_skeleton_md(pack_json) == core_md
    assert pack_md == core_md + "\n"


@pytest.mark.parametrize("pack", ACTIVE_PACK_NAMES)
def test_active_pack_fingerprint_without_skeleton_flag_skips_skeleton_md(
    pack: str, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    spec = _ACTIVE_FIXTURES[pack]
    repo = _write_fixture_repo(tmp_path, pack)
    out = tmp_path / "out"

    _dispatch_pack(pack, [str(spec["cmd"]), str(repo), "--output-dir", str(out)])
    stdout_payload = json.loads(capsys.readouterr().out)

    assert (out / pack / "fingerprint.json").is_file()
    assert not (out / pack / "skeleton.md").exists()
    assert not (out / pack / "skeleton.json").exists()
    assert "skeleton" not in stdout_payload


def test_pack_skeleton_filters_to_pack_suffixes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Running ``<pack>-fingerprint --skeleton`` on a mixed repo emits only that pack's language."""
    repo = tmp_path / "mixed"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "vault.cairo").write_text(str(_ACTIVE_FIXTURES["cairo"]["source"]))
    (repo / "src" / "other.rs").write_text(str(_ACTIVE_FIXTURES["solana"]["source"]))
    (repo / "src" / "circuit.circom").write_text(str(_ACTIVE_FIXTURES["circom"]["source"]))
    out = tmp_path / "out"

    _dispatch_pack("cairo", ["cairo-fingerprint", str(repo), "--output-dir", str(out), "--skeleton"])
    capsys.readouterr()
    cairo_data = json.loads((out / "cairo" / "skeleton.json").read_text(encoding="utf-8"))
    assert [f["path"] for f in cairo_data["files"]] == ["src/vault.cairo"]

    _dispatch_pack("circom", ["circom-fingerprint", str(repo), "--output-dir", str(out), "--skeleton"])
    capsys.readouterr()
    circom_data = json.loads((out / "circom" / "skeleton.json").read_text(encoding="utf-8"))
    assert [f["path"] for f in circom_data["files"]] == ["src/circuit.circom"]
