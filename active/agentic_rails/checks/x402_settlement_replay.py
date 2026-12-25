"""Detector: ``x402`` HTTP payment settlement replay, deadline, TOCTOU, & allowance races."""

from __future__ import annotations

from audit_packs.agentic_rails.checks._common import x402_handler_state, x402_handlers_for
from audit_packs.agentic_rails.detectors import DetectorContext, register
from audit_packs.agentic_rails.findings import Finding


class X402SettlementReplayRaceDetector:
    id = "agentic-x402-settlement-replay-race"
    category = "x402-settlement-replay"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for h in x402_handlers_for(ctx):
            nonce, deadline, settles, unlimited = x402_handler_state(h)
            issues: list[str] = []
            if not nonce:
                issues.append("missing consumed payment nonce/hash replay protection")
            if not deadline:
                issues.append("missing validBefore/deadline expiry bound")
            if not settles:
                issues.append("fulfills request before x402 settlement confirms (TOCTOU race)")
            if unlimited:
                issues.append("grants unlimited uint256.max facilitator allowance")
            if not issues:
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.89,
                message=f"x402 handler `{h.name}`: {'; '.join(issues)}",
                file=h.file,
                line=h.line,
                instruction=h.name,
                context=h.name,
            ))
        return findings


register(X402SettlementReplayRaceDetector())
