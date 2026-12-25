"""Detector: Uniswap v4 hook callback & ``unlockCallback`` PoolManager auth."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks._common import contracts_for, v4_hook_auth_state
from audit_packs.eip7702_hooks.detectors import DetectorContext, register
from audit_packs.eip7702_hooks.findings import Finding


class V4HookCallbackAuthDetector:
    id = "eip7702-v4-hook-callback-auth"
    category = "uniswap-v4-hook-auth"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                is_cb, has_pm = v4_hook_auth_state(fn)
                if is_cb and not has_pm:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.93,
                        message=(
                            f"Uniswap v4 callback `{fn.qualified}` is external/public "
                            "without `onlyPoolManager` / `msg.sender == address(poolManager)` "
                            "authentication; arbitrary callers can forge hook invocations"
                        ),
                        file=fn.file,
                        line=fn.line,
                        instruction=fn.qualified,
                        context=fn.qualified,
                    ))
        return findings


register(V4HookCallbackAuthDetector())
