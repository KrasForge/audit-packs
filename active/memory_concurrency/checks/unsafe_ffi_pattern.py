"""Detector: unsafe memory and FFI boundary patterns."""

from __future__ import annotations

from audit_packs.memory_concurrency.checks._common import (
    functions_for,
    unsafe_ffi_state,
)
from audit_packs.memory_concurrency.detectors import DetectorContext, register
from audit_packs.memory_concurrency.findings import Finding


class UnsafeFfiPatternDetector:
    id = "memconc-unsafe-ffi-pattern"
    category = "unsafe-ffi-pattern"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in functions_for(ctx):
            _ffi, _panic, _catch, _raw, _bounds, reasons = unsafe_ffi_state(fn)
            if reasons:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.89,
                    message=f"Function `{fn.name}` has unsafe memory/FFI pattern: {'; '.join(reasons)}",
                    file=fn.file,
                    line=fn.line,
                    instruction=fn.fid,
                    context=fn.name,
                ))
        return findings


register(UnsafeFfiPatternDetector())
