"""What each pack tells audit-core about itself (``pack_bridge_api = "v1"``).

A :class:`PocRunner` is how a finding earns its execution receipt, so its
patterns decide what counts as proof. ``passed`` and ``executed`` name the test:
``cargo test <filter>`` that matches nothing exits 0, and so do several others.

The cargo and kani patterns were checked against real tool output. The snforge,
aptos/sui, forc, aiken, blueprint and mocha ones follow those tools' documented
formats and have not been run here; a wrong pattern fails closed (the finding
stays a candidate) rather than certifying anything.
"""

from __future__ import annotations

from audit_core.pack_api import PackDescriptor, PocRunner

_CARGO = PocRunner(
    kind="dynamic",
    argv=("cargo", "test", "{test}"),
    executed=r"^test (?:[\w:]+::)?{test} \.\.\. ",
    passed=r"^test (?:[\w:]+::)?{test} \.\.\. ok$",
)
#: A PoC harness asserts the exploit outcome, so success means it is reachable.
_KANI = PocRunner(
    kind="prove",
    argv=("cargo", "kani", "--harness", "{test}"),
    executed=r"^Checking harness (?:[\w:]+::)?{test}\.\.\.",
    passed=r"^Checking harness (?:[\w:]+::)?{test}\.\.\.[\s\S]*?^VERIFICATION:- SUCCESSFUL",
)
_RUST = (_CARGO, _KANI)

_MOVE_LINE = r"^\[ *{status} *\] +(?:[\w:]+::)?{{test}}\b"

_FORGE = PocRunner(
    kind="dynamic",
    argv=("forge", "test", "--match-test", "^{test}$", "-vv"),
    executed=r"^\[(?:PASS|FAIL)[^\]]*\] {test}\(\)",
    passed=r"^\[PASS\] {test}\(\)",
)
_FORGE_WHEN = PocRunner(
    kind="dynamic",
    argv=("forge", "test", "--match-test", "^{test}$", "-vv"),
    executed=r"^\[(?:PASS|FAIL)[^\]]*\] {test}\(\)",
    passed=r"^\[PASS\] {test}\(\)",
    when=("foundry.toml", r"."),
)
_CARGO_WHEN = PocRunner(
    kind="dynamic",
    argv=("cargo", "test", "{test}"),
    executed=r"^test (?:[\w:]+::)?{test} \.\.\. ",
    passed=r"^test (?:[\w:]+::)?{test} \.\.\. ok$",
    when=("Cargo.toml", r"."),
)
_KANI_WHEN = PocRunner(
    kind="prove",
    argv=("cargo", "kani", "--harness", "{test}"),
    executed=r"^Checking harness (?:[\w:]+::)?{test}\.\.\.",
    passed=r"^Checking harness (?:[\w:]+::)?{test}\.\.\.[\s\S]*?^VERIFICATION:- SUCCESSFUL",
    when=("Cargo.toml", r"."),
)
_PYTEST = PocRunner(
    kind="dynamic",
    argv=("pytest", "-v", "-k", "{test}"),
    executed=r"::{test}\b.*\b(?:PASSED|FAILED)\b",
    passed=r"::{test}\b.*\bPASSED\b",
)


def _move(binary: str, argv: tuple[str, ...], when: str) -> PocRunner:
    return PocRunner(
        kind="dynamic", argv=(binary, "move", "test", *argv),
        executed=_MOVE_LINE.format(status=r"(?:PASS|FAIL|TIMEOUT)"),
        passed=_MOVE_LINE.format(status="PASS"),
        when=("Move.toml", when),
    )


def _pack(name: str, tier: str, *runners: PocRunner) -> PackDescriptor:
    return PackDescriptor(
        name=name, module=f"audit_packs.{name}", out_dir=name, tier=tier,
        api="v1", runners=runners)


solana = _pack("solana", "active", *_RUST)
soroban = _pack("soroban", "active", *_RUST)
stylus = _pack("stylus", "active", *_RUST)
cosmwasm = _pack("cosmwasm", "active", *_RUST)
rust_wasm = _pack("rust_wasm", "active", *_RUST)
cairo = _pack("cairo", "active", PocRunner(
    kind="dynamic", argv=("snforge", "test", "{test}"),
    executed=r"^\[(?:PASS|FAIL)\] (?:[\w:]+::)?{test}\b",
    passed=r"^\[PASS\] (?:[\w:]+::)?{test}\b"))
move = _pack(
    "move", "active",
    _move("sui", ("{test}",), r"(?i)\bsui\b"),
    _move("aptos", ("--filter", "{test}"), r"(?i)aptos"))
#: A circuit PoC is a witness the constraints accept and the spec forbids,
#: written as a circom_tester case. TAP names each test on its own result line.
circom = _pack("circom", "active", PocRunner(
    kind="dynamic",
    argv=("npx", "--no-install", "mocha", "--reporter", "tap", "--grep", "{test}"),
    executed=r"^(?:not )?ok \d+ .*\b{test}$",
    passed=r"^ok \d+ .*\b{test}$"))

# High-signal 2026 Basanos security packs (BASANOS-103)
interop = _pack("interop", "active", _FORGE)
eip7702_hooks = _pack("eip7702_hooks", "active", _FORGE)
agentic_rails = _pack("agentic_rails", "active", _FORGE_WHEN, _PYTEST)

# ADR-0015 Wave C multi-substrate security packs (BASANOS-230, BASANOS-231)
memory_concurrency = _pack("memory_concurrency", "active", _CARGO_WHEN, _KANI_WHEN, _PYTEST)
mcp_agentic_rails = _pack("mcp_agentic_rails", "active", _FORGE_WHEN, _PYTEST)
multitenant_rls_authz = _pack("multitenant_rls_authz", "active", _PYTEST)
k8s_cilium_zero_trust = _pack("k8s_cilium_zero_trust", "active", _PYTEST)
supply_chain_hooks = _pack("supply_chain_hooks", "active", _CARGO_WHEN, _PYTEST)

# Counter-ARTEX agentic feedback-amplifier security pack (BASANOS-HARD-04)
agentic_intrusion = _pack("agentic_intrusion", "active", _PYTEST)

ink = _pack("ink", "cold", *_RUST)
sway = _pack("sway", "cold", PocRunner(
    kind="dynamic", argv=("forc", "test", "{test}"),
    executed=r"^\s*test {test}\b.*\.\.\. ",
    passed=r"^\s*test {test}\b.*\.\.\. ok\b"))
#: Aiken prints JSON when stdout is not a terminal.
cardano = _pack("cardano", "cold", PocRunner(
    kind="dynamic", argv=("aiken", "check", "-m", "{test}"),
    executed=r'"title": "{test}"|\b(?:PASS|FAIL) \[[^\]]*\] {test}$',
    passed=r'"title": "{test}",\s*"status": "pass"|\bPASS \[[^\]]*\] {test}$'))
ton = _pack("ton", "cold", PocRunner(
    kind="dynamic", argv=("npx", "--no-install", "blueprint", "test", "-t", "{test}"),
    executed=r"^\s*[✓✕] (?:.* )?{test}(?: \(\d+ ms\))?$",
    passed=r"^\s*✓ (?:.* )?{test}(?: \(\d+ ms\))?$"))

ALL: tuple[PackDescriptor, ...] = (
    solana, cairo, move, circom, cosmwasm, soroban, stylus, rust_wasm,
    interop, eip7702_hooks, agentic_rails,
    memory_concurrency, mcp_agentic_rails, multitenant_rls_authz,
    k8s_cilium_zero_trust, supply_chain_hooks, agentic_intrusion,
    ton, sway, ink, cardano,
)
