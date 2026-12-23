"""Tests for Phase 2.5 — VM semantic diff."""

from __future__ import annotations

import re

from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
    get_framework_profile,
)

# ── Model tests ────────────────────────────────────────────────────────


# ── Normalisation tests ───────────────────────────────────────────────


# ── Framework registry tests ──────────────────────────────────────────


# ── Default comparator tests ─────────────────────────────────────────


# ── Identical profiles → zero mismatches ─────────────────────────────


# ── EVM vs Soroban → flags known mismatches ──────────────────────────


# ── Missing fields → graceful handling ───────────────────────────────


# ── Normalisation avoids false positives ─────────────────────────────


# ── Custom comparator registration ───────────────────────────────────


# ── Risk scoring tests ───────────────────────────────────────────────


# ── Invariant / harness generation tests ─────────────────────────────


# ── Markdown rendering tests ─────────────────────────────────────────


# ── Markdown pipe-escaping tests ─────────────────────────────────────


def _split_md_row(row: str) -> list[str]:
    """Split a Markdown table row into cells on *unescaped* pipes."""
    parts = re.split(r"(?<!\\)\|", row)
    # Drop the empty leading/trailing segments produced by the outer pipes.
    return [p.strip() for p in parts[1:-1]]


# ── Output artefact tests ────────────────────────────────────────────


# ── Cross-chain pair tests ───────────────────────────────────────────


# ── Category coverage test ───────────────────────────────────────────


# ── Registered-extension categories (#2536) ──────────────────────────


# ── Soroban upgrade mechanism (#2555) ────────────────────────────────


def test_soroban_upgrade_model_matches_pack_detector_pattern():
    # Consistency guard: the mechanism named in the vm-diff profile must be the
    # one the Soroban pack detector actually greps for, so the threat model and
    # the detectors point an auditor at the same call site. (#2555)
    from audit_packs.soroban.checks.upgrade_authority import _UPGRADE

    p = get_framework_profile("soroban")
    assert p is not None
    assert _UPGRADE.search(p.upgradeModel) is not None
