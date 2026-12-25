"""Detector: LayerZero V2 ordered-channel revert griefing (head-of-line DoS)."""

from __future__ import annotations

from audit_packs.interop.checks._common import (
    contracts_for,
    is_lz_ordered_contract,
    lz_ordered_receive_state,
)
from audit_packs.interop.detectors import DetectorContext, register
from audit_packs.interop.findings import Finding


class LzOrderedRevertGriefDetector:
    id = "interop-lz-ordered-revert-grief"
    category = "lz-ordered-queue-grief"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface" or not is_lz_ordered_contract(contract):
                continue
            for fn in contract.functions:
                if fn.kind != "function" or fn.name != "_lzReceive":
                    continue
                has_ext, has_nonblocking = lz_ordered_receive_state(contract, fn)
                if has_ext and not has_nonblocking:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.86,
                        message=(
                            f"Ordered LayerZero V2 `{fn.qualified}` executes an "
                            "unguarded external call without try/catch or "
                            "pull-claim fallback; a single revert wedges all "
                            "subsequent channel nonces"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(LzOrderedRevertGriefDetector())
