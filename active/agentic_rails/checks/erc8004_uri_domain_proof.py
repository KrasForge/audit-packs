"""Detector: ``ERC-8004`` agent registry URI/domain proof & ownership checks."""

from __future__ import annotations

from audit_packs.agentic_rails.checks._common import (
    erc8004_uri_fn_state,
    solidity_contracts_for,
)
from audit_packs.agentic_rails.detectors import DetectorContext, register
from audit_packs.agentic_rails.findings import Finding


class Erc8004UriDomainProofDetector:
    id = "agentic-erc8004-uri-domain-proof"
    category = "erc8004-uri-domain-proof"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in solidity_contracts_for(ctx):
            if contract.kind == "interface":
                continue
            for fn in contract.functions:
                is_mut, is_upd, has_owner, has_proof = erc8004_uri_fn_state(contract, fn)
                if not is_mut:
                    continue
                missing: list[str] = []
                if is_upd and not has_owner:
                    missing.append("agentId ownerOf/approval check")
                if not has_proof:
                    missing.append("cryptographic domain proof / metadataHash binding")
                if not missing:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.9,
                    message=(
                        f"ERC-8004 registry `{fn.qualified}` missing "
                        f"{' and '.join(missing)}; attackers can spoof domains "
                        "or swap agent cards"
                    ),
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.qualified,
                    context=fn.qualified,
                ))
        return findings


register(Erc8004UriDomainProofDetector())
