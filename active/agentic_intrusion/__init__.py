"""Agentic Intrusion & Feedback-Amplifier Security Pack (``pack-agentic-intrusion-v1``).

Covers ARTEX-class autonomous exploit-chainer feedback amplifiers across
``app_service``, ``infra_policy``, and ``supply_chain`` targets:
- ``AGENT-AMP-001``: Unauthenticated source maps, OpenAPI/Swagger, GraphQL introspection, or Actuator exposure
- ``AGENT-AMP-002``: Verbose exception handlers leaking stack traces, SQL/ORM, or deserializer error oracles
- ``AGENT-AMP-003``: JWT / OAuth / OIDC dynamic ``alg`` confusion, unpinned ``jku``/``x5u``, or empty client secrets
- ``AGENT-AMP-004``: Long-lived non-expiring tokens, CI ``.env`` / GitHub PATs in build layers, or missing circuit breakers
- ``AGENT-AMP-005``: Missing per-IP / per-token entropy & 404-baseline rate limiting on route probes
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-agentic-intrusion-v1"
PACK_NAME = "agentic_intrusion"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"


def oracle_rules_path() -> Path:
    """Absolute path to the reference Soufflé rule ``oracle_error_leak.dl``."""
    return Path(__file__).resolve().parent / "oracle_error_leak.dl"
