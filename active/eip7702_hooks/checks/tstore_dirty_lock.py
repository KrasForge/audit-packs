"""Detector: EIP-1153 transient storage (``TSTORE``/``TLOAD``) dirty lock lifecycle."""

from __future__ import annotations

from audit_packs.eip7702_hooks.checks._common import contracts_for, tstore_slots_in
from audit_packs.eip7702_hooks.detectors import DetectorContext, register
from audit_packs.eip7702_hooks.findings import Finding


class TstoreDirtyLockDetector:
    id = "eip7702-tstore-dirty-lock"
    category = "eip1153-transient-lifecycle"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for contract in contracts_for(ctx):
            if contract.kind == "interface":
                continue
            # Collect all slots cleared anywhere in the contract so paired
            # _lock()/_unlock() helpers do not false-positive.
            cleared_in_contract: set[str] = set()
            per_fn: list[tuple[object, set[str], set[str]]] = []
            for fn in contract.functions:
                if fn.kind not in ("function", "modifier"):
                    continue
                written, cleared = tstore_slots_in(contract, fn)
                cleared_in_contract.update(cleared)
                per_fn.append((fn, written, cleared))

            for fn, written, cleared in per_fn:
                dirty = sorted(written - cleared - cleared_in_contract)
                if not dirty:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.9,
                    message=(
                        f"`{fn.qualified}` writes EIP-1153 transient slot(s) "
                        f"{', '.join(dirty)} without clearing them to zero on exit; "
                        "dirty transient storage leaks across batched calls in the same tx"
                    ),
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.qualified,
                    context=fn.qualified,
                ))
        return findings


register(TstoreDirtyLockDetector())
