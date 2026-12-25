"""Finding record emitted by ``pack-k8s-cilium-zero-trust-v1`` detectors."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    detector: str
    category: str
    severity: str
    confidence: float
    message: str
    file: str = ""
    line: int = 0
    instruction: str = ""
    context: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
