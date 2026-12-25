"""Detector: unrestricted SSRF in MCP tool HTTP fetch handlers."""

from __future__ import annotations

from audit_packs.mcp_agentic_rails.checks._common import (
    mcp_handlers_for,
    ssrf_state,
)
from audit_packs.mcp_agentic_rails.detectors import DetectorContext, register
from audit_packs.mcp_agentic_rails.findings import Finding


class McpSsrfDetector:
    id = "mcp2-ssrf-unrestricted-fetch"
    category = "mcp-ssrf-unrestricted-fetch"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for h in mcp_handlers_for(ctx):
            has_fetch, has_guard = ssrf_state(h)
            if has_fetch and not has_guard:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.90,
                    message=(
                        f"MCP tool `{h.name}` performs HTTP fetch without host allowlist "
                        "or private/link-local/IMDS (169.254.169.254) SSRF validation"
                    ),
                    file=h.file,
                    line=h.line,
                    instruction=h.fid,
                    context=h.name,
                ))
        return findings


register(McpSsrfDetector())
