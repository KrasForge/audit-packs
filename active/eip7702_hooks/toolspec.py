"""Tool registry for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.runner import which


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    purpose: str
    install_hint: str = ""

    def available(self) -> bool:
        return which(self.binary)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "binary": self.binary,
            "purpose": self.purpose,
            "installHint": self.install_hint,
            "available": self.available(),
        }


_REGISTRY: dict[str, ToolSpec] = {}


def register_tool(spec: ToolSpec) -> ToolSpec:
    _REGISTRY[spec.name] = spec
    return spec


def all_tools() -> list[ToolSpec]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def doctor() -> list[dict]:
    return [spec.to_dict() for spec in all_tools()]


register_tool(ToolSpec(
    name="forge",
    binary="forge",
    purpose="Run Pectra/EIP-7702 & Uniswap v4 Foundry PoCs for execution receipts",
    install_hint="https://getfoundry.sh",
))
register_tool(ToolSpec(
    name="souffle",
    binary="souffle",
    purpose="Cross-check logos.datalog-check-v1 rules in Logos",
    install_hint="Install souffle or KrasForge/Logos",
))
