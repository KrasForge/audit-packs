"""Detector: Wormhole Token Bridge / NTT decimal dust truncation mismatch."""

from __future__ import annotations

from audit_packs.interop.checks._common import contracts_for, wormhole_dust_state
from audit_packs.interop.detectors import DetectorContext, register
from audit_packs.interop.findings import Finding


class WormholeDustTruncationDetector:
    id = "interop-wormhole-dust-truncation"
    category = "wormhole-decimal-dust"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind != "function":
                    continue
                is_wh, normalizes = wormhole_dust_state(contract, fn)
                if is_wh and not normalizes:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.85,
                        message=(
                            f"Wormhole bridge call in `{fn.qualified}` does not "
                            "normalize >8-decimal dust (or hardcodes 1e10) prior "
                            "to transfer/accounting, risking trapped dust or "
                            "cross-chain balance drift"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(WormholeDustTruncationDetector())
