"""Detector: MCP > 2 KiB spill omissions, oversized caps, and indirect prompt-injection leaks."""

from __future__ import annotations

from audit_packs.mcp_agentic_rails.checks._common import (
    mcp_handlers_for,
    mcp_tool_poisoning_hits,
    spill_and_injection_state,
)
from audit_packs.mcp_agentic_rails.detectors import DetectorContext, register
from audit_packs.mcp_agentic_rails.findings import Finding


class McpSpillInjectionLeakDetector:
    id = "mcp2-spill-injection-leak"
    category = "mcp-spill-injection-leak"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for tool_id, ln, has_poison, has_dyn in mcp_tool_poisoning_hits(sf):
                reasons: list[str] = []
                if has_poison:
                    reasons.append("embedded prompt-injection directive or invisible Unicode")
                if has_dyn:
                    reasons.append("dynamic untrusted interpolation into tool description")
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.93,
                    message=f"MCP manifest `{sf.path}` exhibits prompt-injection poisoning: {' and '.join(reasons)}",
                    file=sf.path,
                    line=ln,
                    instruction=tool_id,
                    context=tool_id,
                ))

        for h in mcp_handlers_for(ctx):
            reads_ext, cap_ok, env_ok, reason = spill_and_injection_state(h)
            if reads_ext and (not cap_ok or not env_ok):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high" if not env_ok else "medium",
                    confidence=0.90,
                    message=f"MCP tool handler `{h.name}` has spill/injection leak: {reason}",
                    file=h.file,
                    line=h.line,
                    instruction=h.fid,
                    context=h.name,
                ))
        return findings


register(McpSpillInjectionLeakDetector())
