---
type: concept
title: Other languages
description: What the Cairo, Move, Circom, TON, Sway and Cardano packs look at, and how their platforms change what an auditor must ask.
tags: [cairo, move, circom, ton, sway, cardano]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:40:00.273Z
sources:
  - id: openwiki-source-855e9ad96c531fcde796ec64
    resource: repo://active/cairo/__init__.py
  - id: openwiki-source-5ddca9f12854bc2e263c2344
    resource: repo://active/cairo/source.py
  - id: openwiki-source-547781d5c48b109614527a87
    resource: repo://active/circom/checks/__init__.py
  - id: openwiki-source-f796dd1bdee60b471f9e30ff
    resource: repo://active/circom/taxonomy.py
  - id: openwiki-source-09736c28a130f955d3bfdbc1
    resource: repo://active/move/source.py
  - id: openwiki-source-9f740736e21c1887433a96e8
    resource: repo://cold/cardano/__init__.py
  - id: openwiki-source-afd3b19f5460fd111f07ead5
    resource: repo://cold/cardano/source.py
  - id: openwiki-source-f4869143e51e5c59785a7fd6
    resource: repo://cold/sway/source.py
  - id: openwiki-source-62d198dee4084eb49fb5e939
    resource: repo://cold/ton/source.py
generated: { by: "claude-code", at: "2026-12-23T23:40:00.273Z" }
---

# Other languages

Each of these packs has its own source scanner, because the platform's idea of a program differs.

## Cairo (Starknet)

Numbers are field elements (`felt252`), so overflow behaves differently from Solidity. The scanner sorts functions into external, view, constructor, internal and `l1_handler`. The last kind receives messages from Ethereum and must check who sent them. External tools: scarb, snforge, caracal, amarna.

## Move (Aptos and Sui)

One pack serves both chains. It recognises the chain from the source, and you can set it with `--chain`. The scanner reads visibility, `entry` functions and the abilities of each struct. A struct with `key` is a resource on Aptos. If it has a `UID` field, it is a Sui object. `move-run` needs `--bridge` to [pass on its findings](../workflows/pack-pipeline.md#a-full-run).

## Circom

A circuit is not a contract. It has no callers, no state and no order of transactions, so this pack shares no vulnerability class with the others. The question is always whether a prover can satisfy the constraints with values that the author did not intend.

There are five checks: signals without a constraint, `assert()` used instead of a constraint, missing range checks, divisions by a value that may be zero, and public inputs that nothing constrains.

If `circomspect` analysed the whole code, its results replace three of the five, because it follows the data and is more exact. If it left something out, the pack keeps its own.

The [witness check](../workflows/dynamic-and-proofs.md#circom-can-the-prover-choose-the-output) goes further than patterns.

## TON (cold)

The pack reads FunC and Tact. Contracts communicate only through asynchronous messages, so the scanner looks for the handlers of internal, external and bounced messages.

## Sway (cold)

The pack distinguishes contracts, predicates, scripts and libraries. It reads the ABI, the storage block and the attributes that allow a method to read, write or take payment.

## Cardano (cold)

The pack reads Aiken. A validator is a function that says yes or no to a transaction. There is no caller and no storage. Who signed, and where the value goes, must be read from the transaction. The pack shares nothing with the Rust family and calls `aiken` directly.
