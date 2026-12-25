# audit-packs

Non-EVM ecosystem packs for [audit-core](https://github.com/KrasForge/audit-core).

| Tier | Packs | Meaning |
| --- | --- | --- |
| `active/` | solana, cairo, move, circom, cosmwasm, soroban, stylus, rust_wasm, interop, eip7702_hooks, agentic_rails, memory_concurrency, mcp_agentic_rails, multitenant_rls_authz, k8s_cilium_zero_trust, supply_chain_hooks | Maintained: detectors and runners track their toolchains |
| `cold/` | ton, sway, ink, cardano | Kept importable and tested, not extended |

## Install

```sh
pip install -e ../audit-core -e '.[dev]'
```

audit-core discovers the packs through the `audit_core.packs` entry points. The
`<pack>-run` commands then appear on the `audit-core` CLI.

## The bridge contract

`pack-lock.toml` pins `pack_bridge_api = "v1"`. Under v1 a detector hit is a
**candidate**. It becomes a validated finding only through a receipt from a PoC
that audit-core executed:

```sh
audit-core solana-run ./program
audit-core pack-verify solana --program ./program \
    --finding solana-001-missing-signer --poc tests/poc.rs --test poc_drain
```

audit-core refuses a pack built for another contract version.

## Adding or changing a pack

Every pack has the same skeleton, enforced by `tests/test_skeleton_parity.py`.
Describe it in `audit_packs/registry.py`, add its entry point to
`pyproject.toml`, then run `python scripts/lock.py`.

## Documentation

The wiki starts at [docs/quickstart.md](docs/quickstart.md).
