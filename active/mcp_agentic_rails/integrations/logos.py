"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.mcp_agentic_rails import PACK_ID, rules_path
from audit_packs.mcp_agentic_rails.checks._common import clear_cache, extract_datalog_facts
from audit_packs.mcp_agentic_rails.detectors import DetectorContext
from audit_packs.mcp_agentic_rails.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "mcp_poisoned_tool": MechanismSpec(
        "mcp-spill-injection-leak",
        "MCP tool manifest contains prompt-injection directives or invisible Unicode",
    ),
    "mcp_rugpull_dynamic_desc": MechanismSpec(
        "mcp-spill-injection-leak",
        "MCP tool description dynamically interpolates untrusted remote content",
    ),
    "mcp_spill_overflow_leak": MechanismSpec(
        "mcp-spill-injection-leak",
        "MCP tool handler omits or exceeds the <= 2 KiB (2048-byte) spill ceiling",
    ),
    "mcp_unwrapped_injection_leak": MechanismSpec(
        "mcp-spill-injection-leak",
        "MCP tool handler returns external content without <untrusted_target_code> framing",
    ),
    "llm03_confused_deputy": MechanismSpec(
        "mcp-llm03-confused-deputy",
        "OWASP LLM03 confused-deputy tool executes privileged sink without authz/scope check",
    ),
    "mcp_ssrf_violation": MechanismSpec(
        "mcp-ssrf-unrestricted-fetch",
        "MCP tool performs HTTP fetch without host allowlist or private/IMDS IP guard",
    ),
    "mcp_path_traversal_violation": MechanismSpec(
        "mcp-path-traversal",
        "MCP tool accesses filesystem path without canonical root-containment verification",
    ),
}

OUTPUTS: tuple[str, ...] = tuple(MISSING_MECHANISMS)


def export_datalog_check(ctx: DetectorContext) -> dict[str, Any]:
    """Build a schema-valid ``logos.datalog-check-v1`` document for *ctx*."""
    facts = extract_datalog_facts(ctx)
    clear_cache(ctx)
    return build_datalog_check(
        name=PACK_ID,
        rules=rules_path().read_text(encoding="utf-8"),
        facts=facts,
        outputs=OUTPUTS,
        missing_mechanisms=MISSING_MECHANISMS,
    )


def run_datalog_check(program_dir: Path) -> dict[str, Any]:
    sources = load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    doc = export_datalog_check(ctx)
    derived, backend, skipped = run_with_logos_or_local(doc)
    return {
        "document": doc,
        "derived": derived,
        "backend": backend,
        "skippedReason": skipped,
    }
