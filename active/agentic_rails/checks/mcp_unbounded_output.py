"""Detector: MCP server unbounded tool-output / context-window exhaustion."""

from __future__ import annotations

from audit_packs.agentic_rails.checks._common import (
    mcp_handler_output_state,
    mcp_handlers_for,
)
from audit_packs.agentic_rails.detectors import DetectorContext, register
from audit_packs.agentic_rails.findings import Finding


class McpUnboundedOutputDetector:
    id = "agentic-mcp-unbounded-output"
    category = "mcp-unbounded-output"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for h in mcp_handlers_for(ctx):
            reads_unbounded, caps_output = mcp_handler_output_state(h)
            if reads_unbounded and not caps_output:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.85,
                    message=(
                        f"MCP tool handler `{h.name}` returns data from an "
                        "unbounded file/HTTP/subprocess/DB read with no byte "
                        "limit, truncation, or spill-to-file cap"
                    ),
                    file=h.file,
                    line=h.line,
                    instruction=h.name,
                    context=h.name,
                ))
        return findings


register(McpUnboundedOutputDetector())
