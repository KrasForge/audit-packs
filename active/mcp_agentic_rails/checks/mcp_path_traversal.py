"""Detector: filesystem path traversal in MCP tool handlers."""

from __future__ import annotations

from audit_packs.mcp_agentic_rails.checks._common import (
    mcp_handlers_for,
    path_traversal_state,
)
from audit_packs.mcp_agentic_rails.detectors import DetectorContext, register
from audit_packs.mcp_agentic_rails.findings import Finding


class McpPathTraversalDetector:
    id = "mcp2-path-traversal"
    category = "mcp-path-traversal"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for h in mcp_handlers_for(ctx):
            has_fs, has_guard = path_traversal_state(h)
            if has_fs and not has_guard:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.90,
                    message=(
                        f"MCP tool `{h.name}` accesses a filesystem path without canonical "
                        "resolve()/realpath() root-containment verification (is_relative_to/commonpath)"
                    ),
                    file=h.file,
                    line=h.line,
                    instruction=h.fid,
                    context=h.name,
                ))
        return findings


register(McpPathTraversalDetector())
