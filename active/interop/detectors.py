"""Detector contract and registry for ``pack-interop-v1``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from audit_packs.interop.findings import Finding

from audit_packs.sol_scan import SourceFile


@dataclass
class DetectorContext:
    """Program directory and loaded Solidity source files."""

    program_dir: Path
    sources: list[SourceFile] = field(default_factory=list)
    _parse_cache: dict[str, Any] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    @classmethod
    def from_sources(
        cls, program_dir: Path, files: list[tuple[str, str]]
    ) -> DetectorContext:
        return cls(
            program_dir=program_dir,
            sources=[SourceFile(p, t) for p, t in files],
        )


class Detector(Protocol):
    id: str
    category: str

    def run(self, ctx: DetectorContext) -> list[Finding]: ...


DetectorFn = Callable[[DetectorContext], list[Finding]]

_REGISTRY: dict[str, Detector] = {}


def register(detector: Detector) -> Detector:
    existing = _REGISTRY.get(detector.id)
    if existing is not None and existing is not detector:
        raise ValueError(f"duplicate detector id: {detector.id!r}")
    _REGISTRY[detector.id] = detector
    return detector


def all_detectors() -> list[Detector]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def run_all(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    for det in all_detectors():
        findings.extend(det.run(ctx))
    return findings
