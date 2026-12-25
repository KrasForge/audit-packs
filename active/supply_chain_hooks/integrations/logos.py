"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-supply-chain-hooks-v2``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.supply_chain_hooks import PACK_ID, rules_path
from audit_packs.supply_chain_hooks.checks._common import clear_cache, extract_datalog_facts
from audit_packs.supply_chain_hooks.detectors import DetectorContext
from audit_packs.supply_chain_hooks.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "rust_build_hook_exfil": MechanismSpec(
        "rust-build-hook-exfil",
        "Rust build.rs or proc-macro attempts outbound socket or network/shell execution",
    ),
    "rust_build_hook_obfuscated": MechanismSpec(
        "rust-build-hook-exfil",
        "Rust build.rs or proc-macro decodes obfuscated byte/XOR/base64 payload",
    ),
    "python_setup_hook_exfil": MechanismSpec(
        "python-setup-hook",
        "Python setup.py attempts outbound socket/HTTP or shell downloader execution",
    ),
    "python_setup_hook_obfuscated": MechanismSpec(
        "python-setup-hook",
        "Python setup.py decodes/executes obfuscated payload during installation",
    ),
    "npm_lifecycle_hook_exfil": MechanismSpec(
        "npm-lifecycle-hook",
        "npm preinstall/install/postinstall hook attempts outbound network or shell execution",
    ),
    "npm_lifecycle_hook_obfuscated": MechanismSpec(
        "npm-lifecycle-hook",
        "npm lifecycle hook decodes/executes obfuscated base64/eval payload",
    ),
    "proc_environ_credential_harvest": MechanismSpec(
        "proc-environ-harvest",
        "Build/install hook reads /proc/self/environ or host developer credentials (UNK_DeadDrop)",
    ),
}

OUTPUTS: tuple[str, ...] = tuple(MISSING_MECHANISMS)


def export_datalog_check(ctx: DetectorContext) -> dict[str, Any]:
    """Build a schema-valid ``logos.datalog-check-v1`` document for *ctx*."""
    facts = extract_datalog_facts(ctx)
    clear_cache(ctx)
    return build_datalog_check(
        name=PACK_ID,
        rules=rules_path().read_text(encoding="utf-8"),
        facts=facts,
        outputs=OUTPUTS,
        missing_mechanisms=MISSING_MECHANISMS,
    )


def run_datalog_check(program_dir: Path) -> dict[str, Any]:
    sources = load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    doc = export_datalog_check(ctx)
    derived, backend, skipped = run_with_logos_or_local(doc)
    return {
        "document": doc,
        "derived": derived,
        "backend": backend,
        "skippedReason": skipped,
    }
