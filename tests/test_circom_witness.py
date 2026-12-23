"""The Z3 question about compiled circuits, asked through Logos."""

from __future__ import annotations

import shutil

import pytest
from audit_packs.circom.dynamic import witness
from audit_packs.circom.dynamic.prover import run_prove

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
M = P - 1

# Wire 0 is the constant one, then outputs, then inputs, then the rest.
IS_ZERO = witness.R1cs(P, 4, 1, 1, (({2: 1}, {3: 1}, {0: 1, 1: M}), ({2: 1}, {1: 1}, {})))
NO_SECOND_ROW = witness.R1cs(P, 4, 1, 1, IS_ZERO.constraints[:1])


def _binary(c: witness.R1cs) -> bytes:
    def n(v: int, size: int = 4) -> bytes:
        return v.to_bytes(size, "little")

    def row(r: dict[int, int]) -> bytes:
        return n(len(r)) + b"".join(n(w) + n(v, 32) for w, v in r.items())

    header = n(32) + n(c.prime, 32) + n(c.wires) + n(c.outputs) + n(0) + n(c.inputs) + n(c.wires, 8) + n(len(c.constraints))
    body = b"".join(row(r) for rows in c.constraints for r in rows)
    # Sections come in any order.
    return b"r1cs" + n(1) + n(2) + n(2) + n(len(body), 8) + body + n(1) + n(len(header), 8) + header


def test_the_binary_format_round_trips_and_damage_is_an_error():
    data = _binary(IS_ZERO)
    assert witness.read(data) == IS_ZERO
    for broken in (b"", b"r1cs", data[:60], data[:-3], b"x" + data):
        with pytest.raises(ValueError):
            witness.read(broken)


def test_without_logos_there_is_a_reason_and_no_verdict(tmp_path, monkeypatch):
    monkeypatch.setattr(witness, "HAS_LOGOS", False)
    answer = witness.check(tmp_path / "missing.r1cs")
    assert answer.unique is None and "logos not installed" in answer.detail


@pytest.mark.skipif(not witness.HAS_LOGOS, reason="logos not installed")
class TestWithLogos:
    def _ask(self, tmp_path, circuit):
        path = tmp_path / "c.r1cs"
        path.write_bytes(_binary(circuit))
        return witness.check(path)

    def test_is_zero_determines_its_output(self, tmp_path):
        assert self._ask(tmp_path, IS_ZERO).unique is True

    def test_is_zero_without_its_second_constraint_does_not(self, tmp_path):
        answer = self._ask(tmp_path, NO_SECOND_ROW)
        assert answer.unique is False and "can be" in answer.detail

    def test_contradicting_constraints_are_not_a_proof(self, tmp_path):
        impossible = witness.R1cs(P, 3, 1, 1, (({}, {}, {0: 1}),))
        answer = self._ask(tmp_path, impossible)
        assert answer.unique is None and "VACUOUS" in answer.detail


SOURCES = {
    "bits": (True, """template T() { signal input in; signal output out[4]; var s = 0;
        for (var i = 0; i < 4; i++) { out[i] <-- (in >> i) & 1; out[i] * (out[i] - 1) === 0; s += out[i] * 2**i; }
        s === in; }"""),
    "bits not boolean": (False, """template T() { signal input in; signal output out[4]; var s = 0;
        for (var i = 0; i < 4; i++) { out[i] <-- (in >> i) & 1; s += out[i] * 2**i; }
        s === in; }"""),
    "division": (False, "template T() { signal input a; signal input b; signal output q; q <-- a / b; q * b === a; }"),
}


@pytest.mark.skipif(not (witness.HAS_LOGOS and shutil.which("circom")), reason="needs logos and circom")
@pytest.mark.parametrize("name", SOURCES)
def test_circuits_compiled_by_circom(tmp_path, name):
    unique, source = SOURCES[name]
    (tmp_path / "c.circom").write_text(f"pragma circom 2.0.0;\n{source}\ncomponent main = T();\n")
    steps = {s["step"]: s for s in run_prove(tmp_path)["steps"]}
    assert steps["compile"]["ok"], steps
    assert steps["witness-uniqueness"]["ran"], steps
    assert steps["witness-uniqueness"]["ok"] is unique, steps
