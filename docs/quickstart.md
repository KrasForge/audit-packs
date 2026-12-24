---
type: guide
title: Quickstart
description: What audit-packs is, how to install it next to audit-core, how to run a first audit of a non-EVM program, and where to read more.
tags: [quickstart, installation, packs]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Quickstart

[audit-core](https://github.com/KrasForge/audit-core) understands Solidity. audit-packs adds twelve other ecosystems. A pack does the first half of an audit: it describes the program, models the threats, runs detectors and writes test scaffolds. audit-core then does the rest, from severity to monitoring.

## Install

```sh
pip install -e ../audit-core -e '.[dev]'
```

You need Python 3.11 or newer. audit-core finds the packs by itself, and their commands appear in the `audit-core` CLI.

## First run

```sh
audit-core solana-doctor             # which Solana tools are installed
audit-core solana-run ./program      # results in ./program/audit-output/solana/
```

No external tool is needed for this. The detectors read source text.

Every hit is a **candidate**. To turn one into a validated finding, write a test that shows the exploit, and let audit-core run it:

```sh
audit-core pack-verify solana --program ./program \
    --finding solana-001-missing-signer --poc tests/poc.rs --test poc_drain
```

## Packs

| Tier | Packs |
|---|---|
| Active | solana, cairo, move, circom, cosmwasm, soroban, stylus, rust_wasm |
| Cold | ton, sway, ink, cardano |

Active packs follow their toolchains. Cold packs stay importable and tested, but are not extended.

## Where to read more

| Question | Page |
|---|---|
| How does audit-core find a pack? What is in one? | [The pack model](architecture/pack-model.md) |
| Why is my finding only a candidate? | [Candidates and receipts](architecture/receipts.md) |
| What does `<pack>-run` do, and does it start tools? | [The pack pipeline](workflows/pack-pipeline.md) |
| How do detectors work, and how good are they? | [Detectors](workflows/detectors.md) |
| What do the generated harnesses prove? | [Dynamic runs and proofs](workflows/dynamic-and-proofs.md) |
| What is special about my ecosystem? | [Rust family](ecosystems/rust-family.md), [Other languages](ecosystems/other-languages.md) |
| How do I add a detector or a pack? | [Contributing](development/contributing.md) |
