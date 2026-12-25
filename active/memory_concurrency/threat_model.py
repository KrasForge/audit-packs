"""Phase 2 threat model for ``pack-memory-concurrency-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.memory_concurrency import PACK_ID
from audit_packs.memory_concurrency.fingerprint import run_fingerprint
from audit_packs.memory_concurrency.taxonomy import CATEGORIES

_ACTORS = (
    {
        "id": "crash-power-loss",
        "title": "Crash / Power-Loss / Fault Injector (Laplace)",
        "trusted": False,
        "capability": "Drops un-synced page cache writes and reorders rename/metadata across power loss.",
    },
    {
        "id": "concurrent-scheduler",
        "title": "Adversarial Thread Scheduler / Local Symlink Racer",
        "trusted": False,
        "capability": "Preempts threads between lock acquisitions or swaps files between stat() and open().",
    },
    {
        "id": "untrusted-ffi-caller",
        "title": "Malicious FFI / Native Buffer Caller",
        "trusted": False,
        "capability": "Supplies null/unaligned pointers, oversized lengths, or inputs triggering panics across extern \"C\".",
    },
)

_INVARIANTS = (
    {
        "id": "memconc-inv-flush-barrier",
        "statement": "Every durable WAL, checkpoint, snapshot, or atomic-rename write calls sync_all/sync_data/fsync/fdatasync before commit.",
        "category": "missing-flush-barrier",
    },
    {
        "id": "memconc-inv-no-toctou",
        "statement": "Filesystem mutations use fd-pinned/atomic creation (create_new/O_EXCL/O_NOFOLLOW/openat) and never drop locks between check and write.",
        "category": "toctou-race",
    },
    {
        "id": "memconc-inv-lock-order",
        "statement": "Multi-lock acquisitions form a DAG with zero AB-BA cycles across all functions.",
        "category": "lock-order-inversion",
    },
    {
        "id": "memconc-inv-safe-ffi",
        "statement": "extern \"C\" entrypoints wrap panics in catch_unwind and validate all raw pointers/lengths before unsafe dereference.",
        "category": "unsafe-ffi-pattern",
    },
)


def run_threat_model(program_dir: Path) -> dict:
    fp = run_fingerprint(program_dir)
    return {
        "pack": "memory_concurrency",
        "packId": PACK_ID,
        "programDir": str(Path(program_dir).resolve()),
        "surfacesDetected": fp["surfacesDetected"],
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
