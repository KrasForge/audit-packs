---
type: guide
title: Contributing
description: How to set up a checkout, run the checks that CI runs, add a detector with its fixtures, and add a whole pack.
tags: [contributing, testing, ci, detectors, packs]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:40.682Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-0e460405494a4e99506f0db0
    resource: repo://active/solana/checks/__init__.py
  - id: openwiki-source-7cf413f0e24fc0744c93ac51
    resource: repo://scripts/lock.py
  - id: openwiki-source-35ed68aa6850e05cdad8b32b
    resource: repo://tests/test_pack_precision.py
  - id: openwiki-source-6202d4f61a87b4126d82d141
    resource: repo://tests/test_receipts.py
  - id: openwiki-source-01615ad5c2dd2e48a48e2494
    resource: repo://tests/test_skeleton_parity.py
  - id: openwiki-source-927eddf461e520c1222fc844
    resource: repo://tests/test_solana_fixtures.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Contributing

## Set up and check

Clone audit-core next to this repository, then:

```sh
pip install -e ../audit-core -e '.[dev]'
ruff check . && python scripts/lock.py --check && pytest -q
```

CI runs the same commands with Python 3.11, 3.12 and 3.13, against the current `main` of audit-core. A change there can therefore break the tests here.

The tests need no ecosystem toolchain. The [receipt test](../architecture/receipts.md) with a real run is skipped if `cargo` is missing.

**After every change to a pack, run `python scripts/lock.py` and commit `pack-lock.toml`.** A comment counts as a change too.

## Adding a detector

1. Add the vulnerability class to the pack's `taxonomy.py`, if it is new.
2. Write `checks/<name>.py`: a class with `id`, `category` and `run`, then `register(...)`. Use the helpers in `checks/_common.py`, so that files are not parsed twice.
3. Import the module in `checks/__init__.py`. Without this it never runs.
4. Add a `good` and a `bad` example to `tests/<pack>_golden.py`. The fixture test fails without them.
5. Run `test_pack_precision.py`. If your detector reports something in a clean contract, find out which of the two is wrong. Do not weaken the contract only to get a green test.
6. Consider a case in `test_pack_corpus_recall.py` that removes the protection.

When you look for arithmetic or amounts, blank out strings and comments first.

## Adding a pack

1. Create `active/<pack>/` with the [common skeleton](../architecture/pack-model.md#the-skeleton). Solana is the best model.
2. Describe it in `audit_packs/registry.py` and add it to `ALL`. Take care with the runner patterns, because [they decide what counts as proof](../architecture/receipts.md#proof-runners). Check them against real output of the tool, including a failed test and a name that matches no test.
3. Add the entry point in `pyproject.toml`, and install the package again. Entry points are read from the installed metadata.
4. Add the name to `ACTIVE_PACKS` in audit-core's `pack_api.py`. The parity test compares the two lists.
5. Run `python scripts/lock.py`.

## Moving a pack between tiers

Move the folder, change the tier in the registry and in audit-core's list, and write the lock again. No import changes.
