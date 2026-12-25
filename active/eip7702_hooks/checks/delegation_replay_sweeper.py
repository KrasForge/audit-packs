"""Detector: EIP-7702 delegated-wallet front-run init and sweeper replay."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks._common import (
    contracts_for,
    delegated_init_state,
    delegated_sig_exec_state,
)
from audit_packs.eip7702_hooks.detectors import DetectorContext, register
from audit_packs.eip7702_hooks.findings import Finding


class Eip7702DelegationReplayDetector:
    id = "eip7702-delegation-replay-sweeper"
    category = "eip7702-reinit-replay"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind != "function":
                    continue
                is_init, has_self = delegated_init_state(contract, fn)
                if is_init and not has_self:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.9,
                        message=(
                            f"Delegated-EOA initializer `{fn.qualified}` lacks "
                            "`msg.sender == address(this)` self-call restriction; "
                            "frontrunners can hijack newly delegated EOAs and sweep funds"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))

                is_sig, has_nonce, has_domain = delegated_sig_exec_state(fn)
                if is_sig and (not has_nonce or not has_domain):
                    missing = []
                    if not has_nonce:
                        missing.append("consumed nonce")
                    if not has_domain:
                        missing.append("block.chainid / EIP-712 domain separator")
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.89,
                        message=(
                            f"Signed execution `{fn.qualified}` omits "
                            f"{' and '.join(missing)}, enabling same-chain or "
                            "cross-chain EIP-7702 sweeper replay"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(Eip7702DelegationReplayDetector())
