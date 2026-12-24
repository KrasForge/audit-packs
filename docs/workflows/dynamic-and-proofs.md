---
type: workflow
title: Dynamic runs and proofs
description: What the generated harnesses do and do not prove, how output of external tools becomes findings, and how Circom circuits are checked for ambiguous outputs.
tags: [kani, move-prover, snforge, circom, logos, harness, fuzzing]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-e051369a0fc23f4aef4675f3
    resource: repo://active/cairo/dynamic/prover.py
  - id: openwiki-source-b605d3354a0af06adefebdbe
    resource: repo://active/circom/dynamic/prover.py
  - id: openwiki-source-cfae55355f5babe1ea58f7ae
    resource: repo://active/circom/dynamic/witness.py
  - id: openwiki-source-06a9ff572299df65c01d6e16
    resource: repo://active/move/prover.py
  - id: openwiki-source-7103e819f9b017f1ae1668e9
    resource: repo://active/rust_wasm/kani.py
  - id: openwiki-source-d788bb5509429cae3e4e7985
    resource: repo://active/solana/dynamic/run.py
  - id: openwiki-source-d8c4f5403ebfd371fad476ef
    resource: repo://active/solana/exploit.py
  - id: openwiki-source-d6745c526096acd7a2984056
    resource: repo://cold/cardano/prove.py
  - id: openwiki-source-32ecc8221b0f466e0939f8c8
    resource: repo://cold/ton/dynamic/sandbox.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Dynamic runs and proofs

## Harnesses are scaffolds

The threat model lists invariants, for example "value is conserved". A pack turns each of them into a harness for its ecosystem's tool:

| Packs | Harness for |
|---|---|
| Rust family | Kani |
| move | The Move Prover |
| cairo | snforge property tests |
| sway | `forc test` |
| cardano | `aiken check` |
| ton | `@ton/sandbox` tests |

**A generated harness proves nothing about the program yet.** It contains `TODO` marks where the program's own state and calls belong. Before you fill them in, a Kani harness only checks a small model of the invariant. It can succeed although the contract is broken.

The same holds for the exploit scaffolds from `<pack>-exploit-gen`. The Solana ones fail on purpose until you complete them.

A completed test becomes evidence only through [`pack-verify`](../architecture/receipts.md).

## Running tools

Wrappers for external tools check whether the program is installed, run it with a time limit, and translate its report into findings with the pack's categories. For the Solana dynamic run, panics, broken invariants, failed assertions and failed tests each become a finding.

If the tool is missing, the harness is still written, and the result carries a `skippedReason`.

## Circom: can the prover choose the output?

A circuit is broken if two witnesses with the same inputs satisfy every constraint but give different outputs. `circom-prove` asks this question directly:

1. It compiles the circuit with `circom`.
2. It reads the constraints and writes them as a formula about two witnesses.
3. [Logos](https://github.com/KrasForge/Logos) gives the formula to Z3.
4. If Z3 names two witnesses, the pack checks both against the constraints itself before it reports them.

| Answer | Meaning |
|---|---|
| Unique | The inputs determine all outputs |
| Ambiguous | An output with two possible values, named in the result |
| Unknown | With a reason: no Logos, too large, or no answer in time |

Unknown is never counted as a pass. The check takes circuits with up to 2000 constraints and without custom gates, and has 60 seconds. It examines the first circuit file it finds, so check the others separately.

`circom-prove` also verifies the transcript of the trusted setup with `snarkjs`, if the project includes the key file. If that check cannot be completed, the result is unknown and not "failed".
