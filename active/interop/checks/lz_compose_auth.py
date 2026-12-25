"""Detector: LayerZero V2 ``lzCompose`` endpoint and OApp sender authorization."""

from __future__ import annotations

from audit_packs.interop.checks._common import contracts_for, lz_compose_checks
from audit_packs.interop.detectors import DetectorContext, register
from audit_packs.interop.findings import Finding


class LzComposeAuthDetector:
    id = "interop-lz-compose-auth"
    category = "lz-compose-auth"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                if fn.kind != "function" or fn.name != "lzCompose":
                    continue
                has_endpoint, has_from = lz_compose_checks(fn)
                if has_endpoint and has_from:
                    continue
                missing = []
                if not has_endpoint:
                    missing.append("msg.sender == endpoint")
                if not has_from:
                    missing.append("_from == trusted OApp")
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.92,
                    message=(
                        f"LayerZero V2 `{fn.qualified}` missing "
                        f"{' and '.join(missing)} authorization check; "
                        "arbitrary contracts can spoof EndpointV2.sendCompose"
                    ),
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.qualified,
                    context=fn.qualified,
                ))
        return findings


register(LzComposeAuthDetector())
