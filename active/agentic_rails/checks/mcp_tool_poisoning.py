"""Detector: MCP server tool-poisoning and dynamic untrusted tool descriptions."""

from __future__ import annotations

from audit_packs.agentic_rails.checks._common import mcp_tool_poisoning_hits
from audit_packs.agentic_rails.detectors import DetectorContext, register
from audit_packs.agentic_rails.findings import Finding


class McpToolPoisoningDetector:
    id = "agentic-mcp-tool-poisoning"
    category = "mcp-tool-poisoning"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for tool_id, ln, has_poison, has_dyn in mcp_tool_poisoning_hits(sf):
                reasons: list[str] = []
                if has_poison:
                    reasons.append("embedded prompt-injection directive or hidden Unicode")
                if has_dyn:
                    reasons.append("dynamic untrusted interpolation into tool description")
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.92,
                    message=(
                        f"MCP server `{sf.path}` exhibits tool poisoning: "
                        f"{' and '.join(reasons)}"
                    ),
                    file=sf.path,
                    line=ln,
                    instruction=tool_id,
                    context=tool_id,
                ))
        return findings


register(McpToolPoisoningDetector())
