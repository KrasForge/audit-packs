# Specialist Brief — `pack-eip7702-hooks-v1` (EIP-7702, Uniswap v4 Hooks & EIP-1153)

**Pack ID:** `pack-eip7702-hooks-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & 2026 High-Signal Failure Modes

EIP-7702 (Pectra EOA code delegation), Uniswap v4 singleton `PoolManager` hooks, and EIP-1153 transient storage (`TSTORE`/`TLOAD`) invalidate classical EVM assumptions:

1. **EIP-7702 `tx.origin == msg.sender` Invariant Break (`eip7702-tx-origin-eoa-check`)**
   - Under EIP-7702, an EOA installs a 23-byte delegation indicator (`0xef0100 || implementation`) and executes arbitrary smart-contract code in a single transaction while keeping `msg.sender == tx.origin`.
   - Protocols using `require(tx.origin == msg.sender)` to block flash loans, atomic batching, sandwiching, or reentrancy are completely bypassed.
   - **Invariant:** Never rely on `tx.origin == msg.sender` as an anti-contract, anti-flashloan, or anti-reentrancy gate; use explicit reentrancy locks or commit-reveal / multi-block finality.

2. **EIP-7702 `extcodesize == 0` / `code.length == 0` Assumption (`eip7702-extcodesize-eoa-check`)**
   - Delegated EOAs have `code.length == 23` (prefix `0xef0100`) and can attach or clear delegation across transactions.
   - Assuming `addr.code.length == 0` means "permanently non-contract EOA" (or `code.length > 0` means "immutable contract") breaks both directions under EIP-7702.
   - **Invariant:** Do not gate security on `extcodesize == 0` / `.code.length == 0`; if EIP-7702 awareness is genuinely needed, inspect the `0xef0100` designator explicitly and enforce state-level invariants.

3. **EIP-7702 Delegated-Wallet Re-Init & Sweeper Replay (`eip7702-delegation-replay-sweeper`)**
   - Because EIP-7702 delegation points an EOA's code at a shared implementation without running a constructor, an unguarded `initialize(...)` / `setup(...)` can be front-run by an attacker right after the delegation tx lands (or in the same bundle), setting an attacker owner and sweeping the EOA.
   - Off-chain signed execution/sweep paths (`execute`, `executeBatch`, `sweep`) that omit either a consumed monotonic/bitmap `nonce` OR `block.chainid` / `DOMAIN_SEPARATOR` enable cross-chain (`chain_id = 0` EIP-7702 auth) and same-chain sweeper replay.
   - **Invariant:** `initialize` must enforce `msg.sender == address(this)` (self-call via EOA's own tx) + single-use initialization; signed execution must bind and consume a nonce plus `block.chainid` / EIP-712 domain separator.

4. **Uniswap v4 Hook Callback Authorization (`eip7702-v4-hook-callback-auth`)**
   - External/public Uniswap v4 hook entrypoints (`beforeSwap`, `afterSwap`, `beforeAddLiquidity`, `afterAddLiquidity`, `beforeRemoveLiquidity`, `afterRemoveLiquidity`, `beforeInitialize`, `afterInitialize`, `beforeDonate`, `afterDonate`) and `unlockCallback` are intended to be called exclusively by the singleton `PoolManager`.
   - Omitting `onlyPoolManager` (`msg.sender == address(poolManager)`) allows any caller to invoke hook callbacks with forged `PoolKey` / `BalanceDelta` / `hookData`, corrupting dynamic fees, TWAPs, or hook-held LP custody.

5. **EIP-1153 Transient Storage (`TSTORE`/`TLOAD`) Dirty Lock Lifecycle (`eip7702-tstore-dirty-lock`)**
   - Transient storage persists for the entire transaction, **not** just a single external call.
   - Under EIP-7702 batched calls or Uniswap v4 multi-hop swaps, writing a transient slot (`tstore(slot, val)` or Solidity `transient` state var) without clearing it back to `0` (`tstore(slot, 0)` / `delete`) leaves a **dirty transient slot** that poisons or bypasses subsequent calls in the same transaction.
   - **Invariant:** Every transient lock/context write must be cleared on exit (or paired with an explicit unlock teardown) and checked before overwriting.

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `eip7702-hooks-detect` and derived tuples from `eip7702-hooks-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate each candidate with a Foundry PoC (`forge test --match-test '^<test>$' -vv`, e.g. using `vm.signDelegation` / `vm.attachDelegation`) recorded via `audit-core pack-verify eip7702_hooks`.
