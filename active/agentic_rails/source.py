"""Multi-language source loader and protocol markers for ``pack-agentic-rails-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SolContract, SourceFile, load_files, parse_solidity

SUFFIXES: tuple[str, ...] = (".sol", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".py", ".json")

ERC8004_MARKER_RE = re.compile(
    r"\b(?:ERC8004|IdentityRegistry|AgentRegistry|ReputationRegistry|"
    r"ValidationRegistry|registerAgent|setAgentURI|updateAgentURI|"
    r"agentURI|agentDomain|agentCard|newAgent)\b",
    re.IGNORECASE,
)
X402_MARKER_RE = re.compile(
    r"\b(?:x402|X-PAYMENT|PAYMENT-SIGNATURE|settlePayment|verifyPayment|"
    r"ExactEvmScheme|PaymentPayload|PaymentRequirements|facilitator|"
    r"paymentMiddleware|transferWithAuthorization)\b",
    re.IGNORECASE,
)
MCP_MARKER_RE = re.compile(
    r"@\s*\w*mcp\w*\.tool\b"
    r"|\b(?:FastMCP|McpServer|ListToolsRequestSchema|CallToolRequestSchema|"
    r"mcpServers|registerTool|inputSchema)\b"
    r"|\bserver\.tool\s*\("
    r"|\btools/list\b"
)


def load_program(program_dir: Path) -> list[SourceFile]:
    return load_files(program_dir, suffixes=SUFFIXES)


def parse_solidity_program(sources: list[SourceFile]) -> list[SolContract]:
    contracts: list[SolContract] = []
    for sf in sources:
        if sf.suffix == ".sol":
            contracts.extend(parse_solidity(sf.path, sf.text))
    return contracts
