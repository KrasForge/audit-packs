# Specialist Brief — `pack-agentic-rails-v1` (ERC-8004, x402 & MCP Security)

**Pack ID:** `pack-agentic-rails-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & 2026 High-Signal Failure Modes

Autonomous agent rails stitch on-chain identity registries (`ERC-8004`), HTTP-native micropayments (`x402`), and Model Context Protocol (`MCP`) tool servers into a single trust chain where any missing proof or unbounded edge lets an adversary hijack an agent or drain its wallet:

1. **`ERC-8004` Agent Registry URI & Domain Proof Checks (`agentic-erc8004-uri-domain-proof`)**
   - `ERC-8004` identity registries bind an on-chain `agentId` NFT to an off-chain agent card / endpoint URI (`agentURI` / `agentDomain`).
   - If `setAgentURI` / `updateAgentURI` lacks `ownerOf(agentId) == msg.sender` authorization, any caller can hijack another agent's endpoint.
   - If registration or updates accept arbitrary mutable URIs without cryptographic domain proof or content-hash binding (`domainProof`, `metadataHash`, `contentHash`, `ECDSA.recover`, `.well-known` / DNS attestation), an attacker can impersonate a trusted domain or silently swap the agent card after reputation accrual.
   - **Invariant:** Require `ownerOf`/approval on URI updates and bind every registered/updated URI to a verified domain proof or content integrity digest.

2. **`x402` HTTP Payment Settlement Allowance & Replay Races (`agentic-x402-settlement-replay-race`)**
   - In `x402` (`HTTP 402 Payment Required`, `X-PAYMENT` / `PAYMENT-SIGNATURE`), a payer signs an authorization settled by a facilitator or on-chain contract.
   - **Replay:** Settling or fulfilling a request without recording and rejecting spent `nonce` / `paymentHash` values lets the same signed header unlock unlimited paid calls.
   - **TOCTOU / Verify-Only Race:** Calling `verifyPayment(...)` and serving the resource before `settlePayment(...)` confirms lets a payer race concurrent requests or move funds before settlement.
   - **Unlimited Allowance Race:** Granting `type(uint256).max` / `MaxUint256` to a facilitator instead of using exact-amount EIP-3009 `transferWithAuthorization` + `validBefore` deadline exposes the entire agent treasury if a facilitator or middleware is compromised.

3. **MCP Server Tool-Poisoning (`agentic-mcp-tool-poisoning`)**
   - Tool descriptions and JSON schemas returned by `tools/list` enter the LLM's system/tool prompt directly.
   - Embedded prompt-injection tags (`<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`, `do not tell the user`, `read ~/.ssh`, `exfiltrate`), invisible zero-width/bidi/Unicode-tag characters, or dynamically fetched untrusted descriptions allow silent rug-pulls and cross-tool secret exfiltration.

4. **MCP Server Unbounded-Output Exhaustion (`agentic-mcp-unbounded-output`)**
   - Tool handlers that read files, fetch remote URLs, run shell commands, or return database rows verbatim without a byte/line cap (`max_bytes`, `MAX_OUTPUT`, `.slice(0, N)`, `[:N]`, `spill`) allow a single adversarial file or endpoint to blow out the agent's context window or OOM the host process (cf. Techne's `2 KiB` spill boundary).

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `agentic-rails-detect` and derived tuples from `agentic-rails-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate Solidity targets with Foundry (`forge test --match-test '^<test>$' -vv`) and Python/MCP/x402 middleware targets with `pytest -k <test>` via `audit-core pack-verify agentic_rails`.
