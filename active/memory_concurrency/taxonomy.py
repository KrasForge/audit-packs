"""Vulnerability taxonomy for ``pack-memory-concurrency-v1`` (BASANOS-230)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    """One systems-native memory or concurrency vulnerability class."""

    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-flush-barrier",
        "Missing fsync/sync_all durability barrier on persistent write",
        "high",
        "A WAL, checkpoint, snapshot, or atomic-rename write path flushes "
        "userspace buffers or renames files without calling sync_all/sync_data/"
        "fsync/fdatasync/msync (cf. Laplace #301).",
    ),
    Category(
        "toctou-race",
        "Time-of-Check to Time-of-Use (TOCTOU) filesystem or lock-gap race",
        "high",
        "Code validates a filesystem path or lock-protected state and later "
        "uses or mutates it without atomic fd-pinned operations or re-checking "
        "under a continuous lock.",
    ),
    Category(
        "lock-order-inversion",
        "AB-BA lock-order inversion (potential deadlock)",
        "high",
        "Multiple code paths acquire locks in conflicting orders (A->B and "
        "B->A, directly or transitively), enabling deterministic deadlocks.",
    ),
    Category(
        "unsafe-ffi-pattern",
        "Unsafe memory or FFI boundary hazard",
        "high",
        "An extern \"C\" FFI entrypoint can panic across the ABI boundary, "
        "dereferences raw pointers/slices without null/bounds checks, uses "
        "unguarded transmute, or calls unbounded C buffer functions.",
    ),
    Category(
        "dynamic-violation",
        "Dynamic test / sanitizer / Kani PoC failure",
        "high",
        "A cargo test, Kani harness, or pytest PoC run failed.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
