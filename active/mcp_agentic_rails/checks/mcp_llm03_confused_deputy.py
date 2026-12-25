"""Detector: OWASP LLM03 confused-deputy / excessive-agency MCP tool calls."""

from __future__ import annotations

from audit_packs.mcp_agentic_rails.checks._common import (
    confused_deputy_state,
    mcp_handlers_for,
)
from audit_packs.mcp_agentic_rails.detectors import DetectorContext, register
from audit_packs.mcp_agentic_rails.findings import Finding


class McpLlm03ConfusedDeputyDetector:
    id = "mcp2-llm03-confused-deputy"
    category = "mcp-llm03-confused-deputy"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for h in mcp_handlers_for(ctx):
            has_priv, has_authz = confused_deputy_state(h)
            if has_priv and not has_authz:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.92,
                    message=(
                        f"OWASP LLM03 confused-deputy risk in MCP tool `{h.name}`: "
                        "executes privileged command/mutation or uses ambient credentials "
                        "without GrantView/capability allowlist or caller authorization"
                    ),
                    file=h.file,
                    line=h.line,
                    instruction=h.fid,
                    context=h.name,
                ))
        return findings


register(McpLlm03ConfusedDeputyDetector())
