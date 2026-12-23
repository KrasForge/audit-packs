---
type: architecture
title: Candidates and receipts
description: Why a detector hit stays a candidate, how an executed test earns a receipt, and how each pack's runner patterns decide what counts as proof.
tags: [receipts, proof, bridge, validation, security]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-4d3955d912172e0876abbb82
    resource: repo://audit_packs/registry.py
  - id: openwiki-source-6202d4f61a87b4126d82d141
    resource: repo://tests/test_receipts.py
  - id: openwiki-source-01615ad5c2dd2e48a48e2494
    resource: repo://tests/test_skeleton_parity.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Candidates and receipts

A detector reads text and can be wrong. So a hit enters audit-core as a **candidate**. It becomes a **validated finding** only with a receipt from a test that audit-core itself ran.

## The way of a finding

1. `<pack>-detect` or `<pack>-run` writes `findings.json`.
2. The bridge puts each finding into audit-core's `p6_exploit_development/exploit-candidates.json`.
3. You write a test that asserts the exploit. It must be inside the program's folder.
4. `audit-core pack-verify` runs exactly that test through the pack's runner. If it passed, audit-core writes a receipt.
5. At the next bridging, audit-core checks the receipt and moves the finding to `validated-findings.json`.

If you edit the test afterwards, the receipt is void, and the finding is a candidate again. The reason is recorded with it. `tests/test_receipts.py` shows the whole sequence with a real `cargo` run.

## Proof runners

A runner states the command for one named test, and two patterns for its output:

- `executed`: the test really ran
- `passed`: it succeeded

Both must match, and the exit code must be zero. The exit code alone is not enough: `cargo test <name>` exits with 0 even if no test has that name. Therefore each pattern must contain the name of the test.

| Packs | Runner |
|---|---|
| solana, soroban, stylus, cosmwasm, rust_wasm, ink | `cargo test`, and `cargo kani` for proofs |
| cairo | `snforge test` |
| move | `sui move test` or `aptos move test`, chosen from `Move.toml` |
| circom | `mocha` with TAP output |
| sway | `forc test` |
| cardano | `aiken check` |
| ton | `blueprint test` |

In a Kani proof, the harness asserts the outcome of the exploit. A successful verification means here that the exploit is **reachable**, not that the program is safe.

## How far the patterns are tested

The cargo and Kani patterns were checked against real tool output. The others follow the documented formats and have not been run against the tools. A wrong pattern fails closed: the finding stays a candidate, and nothing is certified by mistake.
