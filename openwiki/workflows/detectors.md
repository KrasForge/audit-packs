---
type: workflow
title: Detectors
description: How packs read source code without a compiler, how detectors are registered and report, and how precision and recall are guarded by tests.
tags: [detectors, static-analysis, precision, recall, taxonomy]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-0e460405494a4e99506f0db0
    resource: repo://active/solana/checks/__init__.py
  - id: openwiki-source-60453d3c15308827b9c40ba5
    resource: repo://active/solana/checks/missing_signer.py
  - id: openwiki-source-20b493a5c1c7f39012fddec2
    resource: repo://active/solana/detectors.py
  - id: openwiki-source-5bd89d1e63baa20bad392ed8
    resource: repo://active/solana/findings.py
  - id: openwiki-source-18cc9621a1ecb8fcfc4d850b
    resource: repo://active/solana/source.py
  - id: openwiki-source-62d198dee4084eb49fb5e939
    resource: repo://cold/ton/source.py
  - id: openwiki-source-dff015afd109db5e594868cc
    resource: repo://tests/test_pack_corpus_recall.py
  - id: openwiki-source-35ed68aa6850e05cdad8b32b
    resource: repo://tests/test_pack_precision.py
  - id: openwiki-source-f7a0f01ad9878a8ff6dd585d
    resource: repo://tests/test_pack_string_literal_fp.py
  - id: openwiki-source-927eddf461e520c1222fc844
    resource: repo://tests/test_solana_fixtures.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Detectors

## Reading the source

Packs do not parse a language completely. They find the structures that matter for an audit with regular expressions and by matching braces: entry points, account constraints, storage, authorisation calls. This needs no compiler and also works on code that does not build.

The price is accuracy. What a scanner returns is a hint, not a fact. An unusual way of writing code can hide a problem or cause a false hit.

## One detector

A detector has an `id`, a `category` from the pack's taxonomy, and a method `run(ctx)`. The context holds the source files and, if there is one, the interface description. Parsed structures are cached there, so that the files are parsed once.

`run` returns `Finding` records with:

- detector and category
- severity: `high`, `medium`, `low` or `info`
- confidence between 0 and 1
- a message, and the place in the code

`active/solana/checks/missing_signer.py` is a good example. It looks for accounts with names like `authority` that do not have to sign. Accounts derived by the program are left out, because they cannot sign like a user.

A detector registers itself when its module is imported. The package `checks` imports all of them. Two different detectors with the same id raise an error.

`findings.json` holds the findings, counts by severity, and `detectorsRun`. With this list, a reader can tell "found nothing" from "did not look".

## Text in strings

Words in messages and comments once caused false hits: `"ETH/USD"` looked like a division. The scanners that look for arithmetic now blank out strings and comments first. `tests/test_pack_string_literal_fp.py` guards this.

## Guarding quality

| Test | What it ensures |
|---|---|
| `test_<pack>_fixtures.py` | Each detector finds its bad example and is silent on its good one |
| `test_pack_precision.py` | All detectors of a pack together find nothing in complete, clean contracts |
| `test_pack_corpus_recall.py` | If a protection is removed from a clean contract, the detector for it reports |

The last one matters because silence alone proves little: a detector that no longer sees anything would pass the precision test too.

These corpora cover eleven packs. Circom is not among them. Its checks have tests of their own.

The examples are small and written for the tests. They do not measure how the detectors do on real projects.
