"""Detector: EIP-7702 broken ``tx.origin == msg.sender`` EOA invariant."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks._common import contracts_for, uses_tx_origin_eoa
from audit_packs.eip7702_hooks.detectors import DetectorContext, register
from audit_packs.eip7702_hooks.findings import Finding


class Eip7702TxOriginEoaDetector:
    id = "eip7702-tx-origin-eoa-check"
    category = "eip7702-eoa-assumption"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind not in ("function", "modifier"):
                    continue
                if uses_tx_origin_eoa(fn):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.92,
                        message=(
                            f"`{fn.qualified}` relies on `tx.origin == msg.sender` "
                            "to enforce EOA-only execution; EIP-7702 delegated "
                            "EOAs execute smart-contract code with "
                            "`msg.sender == tx.origin`"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(Eip7702TxOriginEoaDetector())
