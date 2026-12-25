"""Phase 2 threat model for ``pack-agentic-rails-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.agentic_rails import PACK_ID
from audit_packs.agentic_rails.fingerprint import run_fingerprint
from audit_packs.agentic_rails.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "domain-spoofer",
        "title": "ERC-8004 Registry Impersonator",
        "trusted": False,
        "capability": "Registers or overwrites agentURI/agentDomain without domain proof or ownership.",
    },
    {
        "id": "x402-payer-racer",
        "title": "x402 Payment Replayer / Concurrent Racer",
        "trusted": False,
        "capability": "Replays X-PAYMENT authorizations or races verify-only endpoints before settlement.",
    },
    {
        "id": "malicious-mcp-server",
        "title": "Compromised / Poisoned MCP Tool Server",
        "trusted": False,
        "capability": "Injects hidden prompt instructions in tool descriptions or floods context with unbounded outputs.",
    },
)

_INVARIANTS = (
    {
        "id": "agentic-inv-erc8004-proof",
        "statement": "ERC-8004 URI updates enforce agentId ownership and bind every URI/domain to a verified proof or content hash.",
        "category": "erc8004-uri-domain-proof",
    },
    {
        "id": "agentic-inv-x402-settlement",
        "statement": "x402 handlers consume nonces, enforce deadlines, settle before fulfilling, and avoid unlimited facilitator allowances.",
        "category": "x402-settlement-replay",
    },
    {
        "id": "agentic-inv-mcp-clean-desc",
        "statement": "MCP tool manifests contain static, non-poisoned descriptions with no hidden directives or invisible Unicode.",
        "category": "mcp-tool-poisoning",
    },
    {
        "id": "agentic-inv-mcp-bounded-output",
        "statement": "MCP tool handlers cap or spill output size before returning external file/HTTP/subprocess/DB reads.",
        "category": "mcp-unbounded-output",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "agentic_rails",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "railsDetected": fp["railsDetected"],
        "actors": list(_ACTORS),
        "invariants": list(_INVARIANTS),
        "categories": [
            {
                "id": c.id,
                "title": c.title,
                "defaultSeverity": c.default_severity,
                "summary": c.summary,
            }
            for c in CATEGORIES.values()
        ],
    }
