"""Vulnerability taxonomy for ``pack-supply-chain-hooks-v2`` (BASANOS-231)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One supply-chain build/install hook vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "rust-build-hook-exfil",
        "Suspicious Rust build.rs or proc-macro outbound socket / obfuscated hook",
        "high",
        "A Rust build.rs script or proc-macro crate opens outbound sockets, spawns "
        "network/shell commands, or decodes obfuscated byte/XOR/base64 payloads at compile time.",
    ),
    Category(
        "python-setup-hook",
        "Suspicious Python setup.py install-time network or obfuscated execution hook",
        "high",
        "A Python setup.py or custom build hook opens outbound sockets/HTTP connections, "
        "runs shell downloaders, or decodes and executes obfuscated code during installation.",
    ),
    Category(
        "npm-lifecycle-hook",
        "Suspicious npm preinstall/install/postinstall lifecycle hook",
        "high",
        "An npm package.json lifecycle hook or its referenced script runs shell downloaders, "
        "obfuscated eval/base64 payloads, or outbound network exfiltration on install.",
    ),
    Category(
        "proc-environ-harvest",
        "Build/install hook reads /proc/self/environ or host developer credentials (UNK_DeadDrop)",
        "high",
        "A build or install hook accesses /proc/self/environ, SSH/AWS/npm/Cargo credentials, "
        "or harvests process environment variables for exfiltration.",
    ),
    Category(
        "dynamic-violation",
        "Air-gapped detonation / PoC failure",
        "high",
        "A sandboxed cargo/pytest/Laplace detonation PoC run failed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
