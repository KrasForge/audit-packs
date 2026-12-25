# Specialist Brief — `pack-interop-v1` (Cross-Chain & L2 Interoperability)

**Pack ID:** `pack-interop-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & 2026 High-Signal Failure Modes

Cross-chain messaging endpoints and L2 precompiles expose asymmetric trust boundaries where protocol-level message delivery is separated from application-level authorization, decimal normalization, and liveness:

1. **LayerZero V2 `lzCompose` Dual-Factor Authorization (`interop-lz-compose-auth`)**
   - `EndpointV2.lzCompose` allows **any** contract to call `endpoint.sendCompose(to, guid, index, message)`.
   - Checking only `msg.sender == address(endpoint)` proves the Endpoint delivered the callback — it does **not** prove the expected OApp emitted it.
   - **Invariant:** Every `lzCompose` entrypoint must authenticate **both** `msg.sender == address(endpoint)` **and** `_from == trustedOApp` (or an allowlisted peer/composer mapping).
   - **PoC target:** Deploy a rogue contract calling `endpoint.sendCompose(victimComposer, fakeGuid, 0, craftedMsg)` and demonstrate unauthorized mint/swap/accounting state mutation.

2. **LayerZero V2 Ordered-Queue Revert Griefing (`interop-lz-ordered-revert-grief`)**
   - Ordered OApps (`_acceptNonce` / `nextNonce` / `inboundNonce`) require sequential nonce execution (`nonce == lastNonce + 1`).
   - If `_lzReceive` makes an unguarded external call (e.g., ERC-20 `transfer` to a blacklisted recipient, ERC-777/ERC-721 callback, or AMM swap with tight slippage) without `try/catch` or a pull-payment fallback, a single attacker-crafted or recipient-blocked message permanently wedges the entire cross-chain channel.
   - **Invariant:** Ordered `_lzReceive` handlers must either isolate external calls in `try/catch` with stored retry/claim fallback or use pull-based accounting.

3. **Wormhole Decimal Dust Truncation (`interop-wormhole-dust-truncation`)**
   - Wormhole Token Bridge and NTT normalize transfer amounts to at most **8 decimals** (`10**(decimals - 8)` truncation).
   - Pulling an un-normalized `amount` via `transferFrom` and crediting `amount` while bridging `normalizeAmount(amount)` traps dust forever or creates cross-chain supply/accounting drift; hardcoding `1e10` breaks non-18-decimal tokens (e.g., 6-decimal USDC).
   - **Invariant:** Normalize/remove dust **before** `transferFrom` and accounting (`amount = deNormalize(normalize(amount))` / `removeDust(amount)`), or measure exact balance deltas around the bridge call.

4. **Chainlink CCIP `ccipReceive` / `_ccipReceive` Validation (`interop-ccip-receive-auth`)**
   - Implementing `ccipReceive` directly without `onlyRouter` lets any EOA spoof cross-chain messages.
   - Even when inheriting `CCIPReceiver` (which enforces `onlyRouter`), `_ccipReceive` still receives messages from **any** source chain and **any** sender contract unless both `message.sourceChainSelector` and `abi.decode(message.sender, (address))` are checked against an allowlist.
   - **Invariant:** Enforce router identity, allowlisted `sourceChainSelector`, and allowlisted decoded `sender` (bound per source chain).

5. **Arbitrum `ArbSys` Block & Sequencer Uptime Assumptions (`interop-arbsys-l2-checks`)**
   - On Arbitrum, Solidity's `block.number` returns the **L1 block number**, not the L2 block number (`ArbSys(address(100)).arbBlockNumber()`). Rate limits, lockups, and flash-loan guards keyed by `block.number` collapse multiple L2 blocks into one L1 block.
   - Oracle consumers on Arbitrum calling `latestRoundData()` without checking the L2 Sequencer Uptime Feed (`answer == 0` AND `block.timestamp - startedAt > GRACE_PERIOD_TIME`) accept stale or post-outage liquidation prices.

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `interop-detect` and derived tuples from `interop-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate each candidate with a Foundry PoC (`forge test --match-test '^<test>$' -vv`) recorded via `audit-core pack-verify interop`.
