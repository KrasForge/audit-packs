---
type: architecture
title: The pack model
description: How packs are laid out, imported and discovered by audit-core, the skeleton every pack shares, and what the lock file pins.
tags: [packs, registry, entry-points, lockfile, architecture]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-59ab061a111a1d0c8a039a5a
    resource: repo://audit_packs/__init__.py
  - id: openwiki-source-4d3955d912172e0876abbb82
    resource: repo://audit_packs/registry.py
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
  - id: openwiki-source-7cf413f0e24fc0744c93ac51
    resource: repo://scripts/lock.py
  - id: openwiki-source-01615ad5c2dd2e48a48e2494
    resource: repo://tests/test_skeleton_parity.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# The pack model

## Tiers and imports

In a checkout, packs live in `active/` and `cold/`, so the support tier is visible in the tree. They are still imported as `audit_packs.<pack>`: the package adds both folders to its search path. In a wheel the tiers are flattened into `audit_packs`. Moving a pack between tiers therefore changes no import.

## Discovery

audit-core never names a pack in an import. `pyproject.toml` registers one entry point per pack in the group `audit_core.packs`. Each points to a `PackDescriptor` in `audit_packs/registry.py`, which states:

- the name, the import root and the output folder
- the tier
- the version of the bridge contract, `v1`
- the [proof runners](receipts.md#proof-runners)

audit-core refuses a pack that was built for another contract version.

## The skeleton

Every pack has the same modules, so that the core can drive them alike.

| Module | Role |
|---|---|
| `cli` | One `register()` that adds the pack's commands |
| `source` | Reads the language's files and extracts structures |
| `fingerprint` | Describes the program: interface, entry points, dependencies |
| `threat_model` | Actors, trust boundaries, invariants, assumptions |
| `taxonomy` | The vulnerability classes, their titles and default severities |
| `detectors`, `checks/` | The registry and the detectors themselves |
| `findings` | The flat record that every detector returns |
| `exploit` | Test scaffolds per vulnerability class |
| `toolspec`, `integrations/` | External tools, and what `<pack>-doctor` reports |
| `dynamic/` | Harnesses, test runs and provers |
| `artefacts`, `templates/` | Names and blank forms of the output files |

Some packs add an interface reader, such as `idl` for Solana, `abi` for Cairo or `blueprint` for Cardano.

`tests/test_skeleton_parity.py` checks this for each pack. It also checks that the folders, the registry, the entry points and audit-core's own list of packs agree.

## The lock file

`pack-lock.toml` pins the bridge contract and one SHA-256 digest per pack, over the names and contents of all its files. Every change to a pack is thus visible as a change of the lock, even one in a comment. `python scripts/lock.py` writes the file, and `--check` fails if it is out of date.

Never edit the lock by hand. Go on with [Contributing](../development/contributing.md) if you want to change a pack.
