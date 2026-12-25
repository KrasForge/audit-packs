"""Phase 2 threat model for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.mcp_agentic_rails import PACK_ID
from audit_packs.mcp_agentic_rails.fingerprint import run_fingerprint
from audit_packs.mcp_agentic_rails.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "indirect-prompt-injector",
        "title": "Indirect Prompt-Injection Attacker",
        "trusted": False,
        "capability": "Plants hidden directives in untrusted files/webpages or tool manifests to hijack LLM tool calls.",
    },
    {
        "id": "confused-deputy-abuser",
        "title": "OWASP LLM03 Excessive-Agency Abuser",
        "trusted": False,
        "capability": "Coaxes an agent to invoke privileged shell, DB, or admin-credential tools on attacker-chosen inputs.",
    },
    {
        "id": "ssrf-traversal-attacker",
        "title": "SSRF / Path-Traversal Attacker",
        "trusted": False,
        "capability": "Targets internal metadata endpoints (169.254.169.254) or host secrets via unsanitized URL/path arguments.",
    },
)

_INVARIANTS = (
    {
        "id": "mcp2-inv-spill-envelope",
        "statement": "MCP tool responses enforce <= 2 KiB (2048-byte) spill caps and wrap untrusted target text in <untrusted_target_code> envelopes.",
        "category": "mcp-spill-injection-leak",
    },
    {
        "id": "mcp2-inv-llm03-authz",
        "statement": "Privileged MCP tools verify GrantView/scope allowlists or explicit user approval before executing commands or mutations.",
        "category": "mcp-llm03-confused-deputy",
    },
    {
        "id": "mcp2-inv-ssrf-guard",
        "statement": "MCP HTTP fetch tools enforce host allowlists and reject private, loopback, and cloud-metadata IP ranges.",
        "category": "mcp-ssrf-unrestricted-fetch",
    },
    {
        "id": "mcp2-inv-path-root",
        "statement": "MCP filesystem tools canonicalize paths and prove containment within an allowed workspace root.",
        "category": "mcp-path-traversal",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "mcp_agentic_rails",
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
