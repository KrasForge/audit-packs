# Specialist Brief — `pack-mcp-agentic-rails-v2` (MCP Spill, OWASP LLM03, SSRF & Path Traversal)

**Pack ID:** `pack-mcp-agentic-rails-v2`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & High-Signal Failure Modes

Model Context Protocol (`MCP`) servers and autonomous agent tool bridges sit directly between untrusted external content and privileged host/network/API capabilities (`ADR-0015` §4.2):

1. **MCP `> 2 KiB` Spill & Indirect Prompt-Injection Leaks (`mcp2-spill-injection-leak`)**
   - Returning raw file, HTTP, subprocess, or DB payloads without enforcing a `<= 2,048` byte (`2 KiB`) spill-to-artifact ceiling allows context exhaustion and overflows `Techne`'s spill boundary.
   - Tool manifests containing embedded prompt-injection tags (`<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`), invisible Unicode control/tag characters, or dynamically interpolated remote descriptions—or tool handlers returning raw untrusted external content without `<untrusted_target_code>` framing and ANSI/control-char stripping—expose the orchestrator to indirect prompt injection (`BASANOS-INV-03`).

2. **OWASP `LLM03` Confused-Deputy Tool Calls (`mcp2-llm03-confused-deputy`)**
   - MCP tools that forward LLM-controlled arguments directly into privileged sinks (`subprocess`, `os.system`, `eval`/`exec`, `child_process`, admin/write APIs, SQL mutations, or ambient `ADMIN_TOKEN` / `SERVICE_TOKEN` credentials) without enforcing `GrantView` / capability allowlists, caller authorization, or human-in-the-loop approval let prompt-injected inputs exercise the server's own authority (OWASP `LLM03` / Excessive Agency).

3. **Unrestricted SSRF in Agent / MCP Fetch Tools (`mcp2-ssrf-unrestricted-fetch`)**
   - Agent tools that issue outbound HTTP requests (`requests`, `httpx`, `urllib`, `fetch`, `axios`) to caller-supplied URLs without scheme/host allowlists and private/link-local/cloud-metadata IP rejection (`169.254.169.254`, `127.0.0.1`, RFC1918) let untrusted prompts pivot into internal cluster services and IMDS credentials.

4. **Filesystem Path Traversal in MCP Tools (`mcp2-path-traversal`)**
   - MCP tools opening, reading, writing, or deleting paths derived from tool parameters (`Path(path)`, `open(path)`, `os.path.join(root, path)`, `fs.readFileSync`) without canonical `resolve()` / `realpath()` containment (`is_relative_to`, `commonpath`, prefix check after normalization) allow `../../etc/passwd` or `~/.ssh/id_rsa` escapes.

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `mcp-agentic-rails-detect` and derived tuples from `mcp-agentic-rails-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate Python/TS/MCP servers with `pytest -k <test>` and optional Solidity agent contracts with Foundry (`forge test`) via `audit-core pack-verify mcp_agentic_rails`.
