---
type: workflow
title: The pack pipeline
description: The commands of a pack, the steps and output of a full run, how failures are isolated, and in which packs a run starts external tools.
tags: [cli, pipeline, artifacts, external-tools]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-9c51fc27e66809b24b4c246b
    resource: repo://active/cairo/cli.py
  - id: openwiki-source-9bbc4fdbd36fbd0f66cd37c8
    resource: repo://active/circom/cli.py
  - id: openwiki-source-99d312a211bb45df0f33df63
    resource: repo://active/cosmwasm/cli.py
  - id: openwiki-source-6426ab02efe7c9188b353caa
    resource: repo://active/move/cli.py
  - id: openwiki-source-bb8667dde91e542d0234a98e
    resource: repo://active/rust_wasm/cli.py
  - id: openwiki-source-40e28d10ecdb3bd9cddc7bbe
    resource: repo://active/solana/cli.py
  - id: openwiki-source-ad842ac1d524aa228b5608f3
    resource: repo://active/solana/integrations/_external.py
  - id: openwiki-source-35ec0f7f62b1b90346745cd6
    resource: repo://active/soroban/cli.py
  - id: openwiki-source-24869bdaaf664fc684f6062b
    resource: repo://active/stylus/cli.py
  - id: openwiki-source-2acdf47df9351c845e27eae4
    resource: repo://cold/cardano/cli.py
  - id: openwiki-source-8f888d22744f79b7c9457307
    resource: repo://cold/ink/cli.py
  - id: openwiki-source-b877061b8d2fa5692cc88439
    resource: repo://cold/sway/cli.py
  - id: openwiki-source-aaf6cb72c357b96dcae55dfe
    resource: repo://cold/ton/cli.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# The pack pipeline

## Commands

Each pack adds its own commands. The common ones are:

| Command | Writes |
|---|---|
| `<pack>-init` | Blank forms of all output files |
| `<pack>-fingerprint` | `fingerprint.json` |
| `<pack>-threat-model` | `threat-model.json` |
| `<pack>-detect` | `findings.json` |
| `<pack>-exploit-gen` | `exploit-prep.json` and test scaffolds |
| `<pack>-run` | All of the above, and harnesses for the prover |
| `<pack>-doctor` | Nothing. It lists the tools and how to install them |
| `<pack>-taxonomy` | Nothing. It lists the vulnerability classes |

`rust_wasm` uses the prefix `rust-wasm-`. Most packs have more commands for their own tools, for example `solana-cargo-audit` or `cairo-caracal`. `audit-core --help` lists them all.

Results go to `<program>/audit-output/<pack>/` if you give no `--output-dir`.

## A full run

`<pack>-run` goes through the steps in this order: blank forms, fingerprint, threat model, detectors, exploit scaffolds, prover harnesses, bridge. Some packs also build and check dependencies.

Each step is isolated. If one fails, the run records the error and goes on. **So look at the errors in the summary at the end.** A missing file can mean a failed step, and an untouched blank form looks like an empty result.

The last step hands the findings to audit-core as [candidates](../architecture/receipts.md). Move is the exception: `move-run` does this only with `--bridge`.

## Does a run start external tools?

| Packs | `<pack>-run` |
|---|---|
| circom | Starts the tools that are installed. `--skip-tools` prevents it |
| soroban | Starts none, unless you give `--no-skip-tools` |
| All others | Never starts any, and no flag changes this |

For the others, use the single commands to run a tool, such as `solana-kani` or `stylus-build`. In `cosmwasm-run`, `--skip-tools` also leaves out the Kani harnesses.

## When a tool is missing

A missing tool is not an error. The result says `ran: false` and gives a `skippedReason`. Read this as "not checked", never as "nothing found".
