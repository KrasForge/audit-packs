"""Detector: Chainlink CCIP ``ccipReceive`` / ``_ccipReceive`` validation."""

from __future__ import annotations

from audit_packs.interop.checks._common import (
    CCIP_MARKER_RE,
    ccip_receive_checks,
    contracts_for,
)
from audit_packs.interop.detectors import DetectorContext, register
from audit_packs.interop.findings import Finding


class CcipReceiveAuthDetector:
    id = "interop-ccip-receive-auth"
    category = "ccip-receive-validation"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind != "function" or fn.name not in ("ccipReceive", "_ccipReceive"):
                    continue
                if not (
                    CCIP_MARKER_RE.search(contract.body)
                    or CCIP_MARKER_RE.search(fn.params)
                    or any("CCIP" in b for b in contract.bases)
                ):
                    continue
                has_router, has_source_chain, has_sender = ccip_receive_checks(contract, fn)
                if has_router and has_source_chain and has_sender:
                    continue
                missing = []
                if not has_router:
                    missing.append("router authorization")
                if not has_source_chain:
                    missing.append("sourceChainSelector allowlist")
                if not has_sender:
                    missing.append("decoded sender allowlist")
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.9,
                    message=(
                        f"Chainlink CCIP `{fn.qualified}` missing "
                        f"{', '.join(missing)}"
                    ),
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.qualified,
                    context=fn.qualified,
                ))
        return findings


register(CcipReceiveAuthDetector())
