"""Detector: Arbitrum ``ArbSys`` L2 block number & sequencer uptime feed checks."""

from __future__ import annotations

from audit_packs.interop.checks._common import (
    arbsys_fn_state,
    contracts_for,
    is_arbsys_l2_contract,
)
from audit_packs.interop.detectors import DetectorContext, register
from audit_packs.interop.findings import Finding


class ArbSysL2ChecksDetector:
    id = "interop-arbsys-l2-checks"
    category = "arbsys-l2-assumptions"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface" or not is_arbsys_l2_contract(contract):
                continue
            for fn in contract.functions:
                if fn.kind != "function":
                    continue
                uses_l1_blk, uses_arbsys, reads_oracle, checks_seq = arbsys_fn_state(
                    contract, fn
                )
                if uses_l1_blk and not uses_arbsys:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.84,
                        message=(
                            f"Arbitrum L2 `{fn.qualified}` uses L1 `block.number` "
                            "instead of `ArbSys(address(100)).arbBlockNumber()`, "
                            "collapsing multi-block L2 intervals"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
                if reads_oracle and not checks_seq:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.88,
                        message=(
                            f"Arbitrum L2 `{fn.qualified}` reads oracle price "
                            "without checking the L2 sequencer uptime feed and "
                            "post-outage grace period"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(ArbSysL2ChecksDetector())
