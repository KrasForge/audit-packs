"""Export and evaluate ``logos.datalog-check-v1`` rules for ``pack-memory-concurrency-v1``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from audit_packs.memory_concurrency import PACK_ID, rules_path
from audit_packs.memory_concurrency.checks._common import clear_cache, extract_datalog_facts
from audit_packs.memory_concurrency.detectors import DetectorContext
from audit_packs.memory_concurrency.source import load_program

from audit_packs.datalog_rules import (
    MechanismSpec,
    build_datalog_check,
    run_with_logos_or_local,
)

MISSING_MECHANISMS: dict[str, MechanismSpec] = {
    "missing_flush_barrier": MechanismSpec(
        "missing-flush-barrier",
        "Durable WAL/checkpoint/snapshot write omits OS fsync/sync_all barrier",
    ),
    "toctou_race_fn": MechanismSpec(
        "toctou-race",
        "Filesystem or lock-gap TOCTOU race without atomic fd guard or re-check",
    ),
    "lock_order_inversion": MechanismSpec(
        "lock-order-inversion",
        "AB-BA lock-order cycle across functions creates deadlock risk",
    ),
    "ffi_panic_ub": MechanismSpec(
        "unsafe-ffi-pattern",
        "extern \"C\" FFI entrypoint can panic across ABI boundary without catch_unwind",
    ),
    "unchecked_raw_ptr_ffi": MechanismSpec(
        "unsafe-ffi-pattern",
        "Unsafe raw pointer/slice/C buffer operation lacks null or bounds check",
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
