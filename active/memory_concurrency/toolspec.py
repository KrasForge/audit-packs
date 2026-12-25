"""Tool registry for ``pack-memory-concurrency-v1``."""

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
    name="cargo",
    binary="cargo",
    purpose="Run Rust PoCs and sanitizer tests for pack-memory-concurrency-v1",
    install_hint="https://rustup.rs",
))
register_tool(ToolSpec(
    name="kani",
    binary="cargo-kani",
    purpose="Run bounded model-checking proofs for unsafe Rust FFI and memory bounds",
    install_hint="cargo install --locked kani-verifier",
))
register_tool(ToolSpec(
    name="pytest",
    binary="pytest",
    purpose="Run C/C++/Go/Laplace wrapper PoC harnesses",
    install_hint="pip install pytest",
))
register_tool(ToolSpec(
    name="souffle",
    binary="souffle",
    purpose="Cross-check logos.datalog-check-v1 rules in Logos",
    install_hint="Install souffle or KrasForge/Logos",
))
