"""Memory & Concurrency Security Pack (``pack-memory-concurrency-v1``, BASANOS-230).

Covers ``systems_native`` (Rust, C/C++, Go) memory-safety, durability, and
concurrency failure modes:
- Missing fsync/flush durability barriers (modeled on Laplace #301)
- Time-of-Check to Time-of-Use (TOCTOU) filesystem & lock-gap races
- Cross-function AB-BA lock-order inversions
- Unsafe memory / FFI boundary hazards (panic across FFI, unchecked raw pointers,
  unbounded transmute/C buffer sinks)
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-memory-concurrency-v1"
PACK_NAME = "memory_concurrency"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
