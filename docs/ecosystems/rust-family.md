---
type: concept
title: Rust family
description: What the Solana, CosmWasm, Soroban, Stylus and ink! packs share through rust_wasm, and what each of them looks at.
tags: [rust, wasm, solana, cosmwasm, soroban, stylus, ink]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-1845336d720c09ce2f0e0770
    resource: repo://active/cosmwasm/source.py
  - id: openwiki-source-69079697155cfdbc0cc2698e
    resource: repo://active/rust_wasm/__init__.py
  - id: openwiki-source-6af747d29772e65b4313f9e7
    resource: repo://active/rust_wasm/cargo.py
  - id: openwiki-source-d69235950de332210450fc8c
    resource: repo://active/rust_wasm/crates.py
  - id: openwiki-source-b93939bc3d637692bf799045
    resource: repo://active/rust_wasm/overflow.py
  - id: openwiki-source-98a16c0dc89ccb95ee212c8a
    resource: repo://active/solana/fingerprint.py
  - id: openwiki-source-c16d4f5c14ab15d6d9e4b33d
    resource: repo://active/soroban/source.py
  - id: openwiki-source-0a90abba055c39503f4236e9
    resource: repo://cold/ink/source.py
  - id: openwiki-source-fc5f8c69833fb8cf851c6f7e
    resource: repo://cold/sway/checks/unchecked_arithmetic.py
  - id: openwiki-source-f13257a2633a78e13d9a731c
    resource: repo://cold/sway/fingerprint.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Rust family

Six packs audit Rust that is compiled to Wasm or SBF. Five are for one platform. `rust_wasm` is a pack for other Rust programs, and at the same time the shared base.

## What rust_wasm shares

- **Dependencies**: `crates` reads `Cargo.toml` and `Cargo.lock`.
- **Known vulnerabilities**: `cargo` wraps `cargo audit`.
- **Overflow**: `overflow` looks for arithmetic on values such as amounts or balances without `checked_` or `saturating_` methods. It also reads whether the release profile switches overflow checks on. Rust switches them off in release builds by default, so such a sum can wrap silently.
- **Proofs**: `kani` makes [Kani harnesses](../workflows/dynamic-and-proofs.md#harnesses-are-scaffolds) from invariants.

The dependency goes one way: packs import `rust_wasm`, and `rust_wasm` imports no pack. A change there can affect all of them, so run the whole test suite. Sway is not Rust, but uses some of these helpers too.

## The platforms

| Pack | What it reads |
|---|---|
| solana | Anchor account structs with their constraints, instructions, derived addresses (PDAs) and the IDL. For programs without Anchor, only a partial description |
| cosmwasm | Entry points such as `execute`, `migrate` and `reply`, and the IBC hooks |
| soroban | Exported functions, `require_auth` calls, the three storage tiers, upgrades and calls to other contracts |
| stylus | Contracts for Arbitrum with `stylus-sdk` |
| ink (cold) | Messages and constructors, whether they change state or take payment, storage and events |

### Solana

The threat model differs most from Solidity here. The caller passes all accounts in, so the program must check each one: Is it signed? Who owns it? Is it of the right type? Many of the detectors are about these questions.

If there is an IDL, the pack prefers it to the source for instructions and accounts. It looks in `target/idl/`, `idl/` and the program's folder. You can also name it with `--idl`.
