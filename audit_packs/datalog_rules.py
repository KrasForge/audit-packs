"""Shared ``logos.datalog-check-v1`` builder and evaluator for 2026 audit packs.

Every 2026 pack ships a stratified Datalog ruleset (``rules.dl``) alongside its
imperative static detectors so the same structural facts can be exported to
Logos (``logos check-datalog`` / Soufflé cross-check) or evaluated locally via
:class:`audit_core.logic.Datalog`.

Documents produced by :func:`build_datalog_check` conform strictly to
``https://github.com/KrasForge/Logos/schemas/logos.datalog-check-v1.json``
(``additionalProperties: false``).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from audit_core.logic import Datalog

DATALOG_CONTRACT = "logos.datalog-check-v1"

Const = str | int | float
FactMap = Mapping[str, Sequence[Sequence[Const]]]


@dataclass(frozen=True, slots=True)
class MechanismSpec:
    """Metadata for a derived output predicate that signals a missing guard."""

    kind: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "message": self.message}


def evaluate_local(
    rules: str,
    facts: FactMap,
    outputs: Sequence[str],
) -> dict[str, list[list[Const]]]:
    """Evaluate stratified Datalog *rules* over *facts* using ``audit_core.logic``."""
    engine = Datalog().add_rules(rules)
    for pred, rows in facts.items():
        if rows:
            engine.add_facts(pred, [tuple(r) for r in rows])
    model = engine.run(provenance=False)
    derived: dict[str, list[list[Const]]] = {}
    for pred in outputs:
        rows = sorted(model.query(pred), key=lambda r: tuple(str(x) for x in r))
        derived[pred] = [list(r) for r in rows]
    return derived


def build_datalog_check(
    *,
    name: str,
    rules: str,
    facts: FactMap,
    outputs: Sequence[str],
    expected: Mapping[str, Sequence[Sequence[Const]]] | None = None,
    missing_mechanisms: Mapping[str, MechanismSpec | Mapping[str, str]] | None = None,
    observed: Mapping[str, Mapping[str, Sequence[Sequence[Const]]]] | None = None,
) -> dict[str, Any]:
    """Assemble a schema-valid ``logos.datalog-check-v1`` document.

    When *expected* is omitted, the local stratified Datalog engine derives the
    expected relation tuples for every predicate in *outputs* so the exported
    document is immediately self-contained for ``logos check-datalog``.
    """
    unique_outputs = list(dict.fromkeys(outputs))
    norm_facts: dict[str, list[list[Const]]] = {
        pred: [list(row) for row in rows]
        for pred, rows in sorted(facts.items())
        if rows
    }
    if expected is None:
        norm_expected = evaluate_local(rules, norm_facts, unique_outputs)
    else:
        norm_expected = {
            pred: [list(row) for row in expected.get(pred, ())]
            for pred in unique_outputs
        }

    doc: dict[str, Any] = {
        "contract": DATALOG_CONTRACT,
        "name": name,
        "rules": rules,
        "facts": norm_facts,
        "outputs": unique_outputs,
        "expected": norm_expected,
    }
    if observed:
        doc["observed"] = {
            engine: {
                pred: [list(row) for row in rows]
                for pred, rows in rels.items()
            }
            for engine, rels in observed.items()
        }
    if missing_mechanisms:
        mm: dict[str, dict[str, str]] = {}
        for pred, spec in missing_mechanisms.items():
            if isinstance(spec, MechanismSpec):
                mm[pred] = spec.to_dict()
            else:
                mm[pred] = {
                    "kind": str(spec["kind"]),
                    "message": str(spec["message"]),
                }
        doc["missing_mechanisms"] = mm
    return doc


def run_with_logos_or_local(
    document: dict[str, Any],
) -> tuple[dict[str, list[list[Const]]], str, str]:
    """Evaluate *document* via Logos when available, else local Datalog.

    Returns ``(derived, backend, skipped_reason)``.
    """
    outputs = list(document["outputs"])
    try:
        from audit_core import logos_client

        [receipt] = logos_client.ask([document])
        result = receipt.get("result")
        if isinstance(result, dict):
            raw_derived = result.get("derived") or result.get("relations")
            if isinstance(raw_derived, dict):
                derived = {
                    pred: [list(r) for r in raw_derived.get(pred, [])]
                    for pred in outputs
                }
                return derived, "logos", ""
        reason = logos_client.error_text(receipt) or "Logos returned no derived relations"
    except Exception as exc:  # noqa: BLE001 — degrade cleanly when Logos is absent
        reason = str(exc)

    local = evaluate_local(document["rules"], document["facts"], outputs)
    return local, "python-fallback", reason
