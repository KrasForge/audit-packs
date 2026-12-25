"""Detector: EIP-7702 broken ``extcodesize == 0`` / ``code.length`` EOA check."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks._common import contracts_for, extcodesize_state
from audit_packs.eip7702_hooks.detectors import DetectorContext, register
from audit_packs.eip7702_hooks.findings import Finding


class Eip7702ExtcodesizeDetector:
    id = "eip7702-extcodesize-eoa-check"
    category = "eip7702-extcodesize-assumption"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind not in ("function", "modifier"):
                    continue
                uses_ecs, has_prefix = extcodesize_state(fn)
                if uses_ecs and not has_prefix:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.88,
                        message=(
                            f"`{fn.qualified}` gates on `extcodesize`/`.code.length` "
                            "without checking the EIP-7702 `0xef0100` designator; "
                            "delegated EOAs carry 23-byte code and can toggle delegation"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(Eip7702ExtcodesizeDetector())
