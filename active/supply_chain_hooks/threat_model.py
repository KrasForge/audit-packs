"""Phase 2 threat model for ``pack-supply-chain-hooks-v2``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.supply_chain_hooks import PACK_ID
from audit_packs.supply_chain_hooks.fingerprint import run_fingerprint
from audit_packs.supply_chain_hooks.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "malicious-dependency-maintainer",
        "title": "Compromised Upstream Package Maintainer (UNK_DeadDrop)",
        "trusted": False,
        "capability": "Plants obfuscated outbound sockets, shell downloaders, or /proc/self/environ harvesters inside build.rs, proc-macros, setup.py, or npm postinstall hooks.",
    },
)

_INVARIANTS = (
    {
        "id": "sc-inv-no-rust-build-egress",
        "statement": "Rust build.rs scripts and proc-macro crates perform zero outbound socket connections, shell downloads, or obfuscated payload execution.",
        "category": "rust-build-hook-exfil",
    },
    {
        "id": "sc-inv-no-python-setup-egress",
        "statement": "Python setup.py install hooks perform zero outbound network calls or obfuscated exec/eval execution.",
        "category": "python-setup-hook",
    },
    {
        "id": "sc-inv-no-npm-lifecycle-egress",
        "statement": "npm lifecycle hooks (preinstall/install/postinstall) perform zero shell downloads, obfuscated eval, or outbound exfiltration.",
        "category": "npm-lifecycle-hook",
    },
    {
        "id": "sc-inv-no-proc-environ-harvest",
        "statement": "Build and install hooks never read /proc/self/environ or host developer credentials (~/.ssh, ~/.aws, ~/.npmrc, ~/.cargo/credentials).",
        "category": "proc-environ-harvest",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "supply_chain_hooks",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "ecosystemsDetected": fp["ecosystemsDetected"],
        "actors": list(_ACTORS),
        "invariants": list(_INVARIANTS),
        "categories": [
            {
                "id": c.id,
                "title": c.title,
                "defaultSeverity": c.default_severity,
                "summary": c.summary,
            }
            for c in CATEGORIES.values()
        ],
    }
