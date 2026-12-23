"""Do the inputs of a compiled circuit determine its outputs?

A circuit is under-constrained when two witnesses with the same inputs satisfy
every constraint and differ in an output: the prover then chooses the output.
This reads the constraints circom wrote (``.r1cs``), states that question as
SMT-LIB over the integers modulo the field's prime, and lets Logos ask Z3.

``unique`` and ``ambiguous`` are both answers. Anything else (no Logos, a circuit
too large, no answer in time) is ``None`` with a reason, never a pass. A pair of
witnesses is checked against the constraints here before it is reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

try:
    from logos.runners import smt as _smt

    HAS_LOGOS = True
except ImportError:
    HAS_LOGOS = False

#: Past this Z3 has no realistic chance, and the formula alone takes long to read.
MOST_CONSTRAINTS = 2000

Row = dict[int, int]  # wire -> coefficient


@dataclass(frozen=True)
class R1cs:
    prime: int
    wires: int
    outputs: int  # wires 1 ..= outputs; the inputs follow them
    inputs: int
    constraints: tuple[tuple[Row, Row, Row], ...]


@dataclass(frozen=True)
class Answer:
    unique: bool | None
    detail: str


def read(data: bytes) -> R1cs:
    """The parts of iden3's binary format, version 1, that the question needs."""
    at = 0

    def number(size: int = 4) -> int:
        nonlocal at
        if at + size > len(data):
            raise ValueError("the .r1cs file ends too early")
        at += size
        return int.from_bytes(data[at - size:at], "little")

    if data[:4] != b"r1cs":
        raise ValueError("not an .r1cs file")
    at = 4
    version, count = number(), number()
    if version != 1:
        raise ValueError(f".r1cs version {version}")
    sections: dict[int, int] = {}
    for _ in range(count):
        kind, size = number(), number(8)
        sections[kind] = at
        at += size
    if not {1, 2} <= sections.keys():
        raise ValueError("the .r1cs file has no header or no constraints")
    if sections.keys() - {1, 2, 3}:
        raise ValueError("the circuit uses custom gates, which are not constraints of this form")
    at = sections[1]
    size = number()
    prime, wires, outputs, public, private = number(size), number(), number(), number(), number()
    number(8)
    total = number()
    if total > MOST_CONSTRAINTS:
        raise ValueError(f"{total} constraints are more than the {MOST_CONSTRAINTS} this check takes on")
    at = sections[2]

    def row() -> Row:
        found = {}
        for _ in range(number()):
            wire = number()
            found[wire] = number(size) % prime
        return {w: c for w, c in found.items() if c}

    rows = tuple((row(), row(), row()) for _ in range(total))
    return R1cs(prime, wires, outputs, public + private, rows)


def _sum(row: Row, prime: int, copy: int, inputs: range) -> str:
    terms = []
    for wire, c in sorted(row.items()):
        c = c - prime if c > prime // 2 else c
        value = str(c) if c >= 0 else f"(- {-c})"
        terms.append(value if wire == 0 else f"(* {value} {_name(wire, copy, inputs)})")
    return "0" if not terms else terms[0] if len(terms) == 1 else f"(+ {' '.join(terms)})"


def _name(wire: int, copy: int, inputs: range) -> str:
    return f"w{wire}" if wire in inputs else f"w{wire}_{copy}"


def question(circuit: R1cs) -> str:
    """The SMT-LIB text: two witnesses, the same inputs, and a differing output as the violation."""
    p, inputs = circuit.prime, range(circuit.outputs + 1, circuit.outputs + 1 + circuit.inputs)
    out: list[str] = []
    fresh = 0

    def zero(term: str) -> str:
        """*term* is a multiple of the prime."""
        nonlocal fresh
        fresh += 1
        out.append(f"(declare-const k{fresh} Int)")
        return f"(= {term} (* {p} k{fresh}))"

    used = {w for rows in circuit.constraints for row in rows for w in row} | set(range(1, circuit.outputs + 1))
    for name in sorted({_name(w, copy, inputs) for w in used - {0} for copy in (1, 2)}):
        out.append(f"(declare-const {name} Int)\n(assert (and (<= 0 {name}) (< {name} {p})))")
    for copy in (1, 2):
        for a, b, c in circuit.constraints:
            left, right, result = (_sum(row, p, copy, inputs) for row in (a, b, c))
            if not c:
                # The modulus is prime: a product is zero only if a factor is. This keeps most gadgets linear.
                claim = f"(or {zero(left)} {zero(right)})"
            elif not a or not b:
                claim = zero(result)
            else:
                claim = zero(f"(- (* {left} {right}) {result})")
            out.append(f"(assert {claim})")
    for wire in range(1, circuit.outputs + 1):
        out.append(f"(declare-const violation_{wire} Bool)\n"
                   f"(assert (= violation_{wire} (not (= w{wire}_1 w{wire}_2))))")
    return "\n".join(out) + "\n"


def satisfies(circuit: R1cs, witness: dict[int, int]) -> bool:
    def value(row: Row) -> int:
        return sum(c * (1 if w == 0 else witness.get(w, 0)) for w, c in row.items())

    return all((value(a) * value(b) - value(c)) % circuit.prime == 0 for a, b, c in circuit.constraints)


def names(sym: str) -> dict[int, str]:
    """Wire -> signal, from circom's ``.sym`` file."""
    found: dict[int, str] = {}
    for line in sym.splitlines():
        parts = line.strip().split(",", 3)
        if len(parts) == 4 and re.fullmatch(r"\d+", parts[1]):
            found.setdefault(int(parts[1]), parts[3])
    return found


def check(r1cs: Path, sym: Path | None = None, *, timeout: float = 60) -> Answer:
    """Whether the outputs are unique, or a reason why that is not known."""
    if not HAS_LOGOS:
        return Answer(None, "logos not installed (pip install logos-verify from KrasForge/Logos)")
    try:
        circuit = read(r1cs.read_bytes())
    except (OSError, ValueError) as error:
        return Answer(None, str(error))
    if not circuit.outputs:
        return Answer(None, "the circuit has no output, so there is nothing the prover could choose")
    receipt = _smt.run("circom-witness", question(circuit), _smt.Limits(seconds=timeout))
    if receipt["status"] == "PROVEN_UNBOUNDED":
        return Answer(True, f"the inputs determine all {circuit.outputs} output(s)")
    if receipt["status"] != "REFUTED":
        error = receipt["error"] or {"code": receipt["status"], "message": ""}
        return Answer(None, f"z3 gave no answer: {error['code']}: {error['message']}")

    state = receipt["counterexample"]["steps"][0]["state"]
    inputs = range(circuit.outputs + 1, circuit.outputs + 1 + circuit.inputs)
    first, second = ({w: int(state.get(_name(w, copy, inputs), 0)) for w in range(1, circuit.wires)} for copy in (1, 2))
    differing = [w for w in range(1, circuit.outputs + 1) if first[w] != second[w]]
    if not differing or not satisfies(circuit, first) or not satisfies(circuit, second):
        return Answer(None, "z3 named two witnesses that do not satisfy the constraints; not reported as a finding")
    signal = names(sym.read_text()) if sym and sym.is_file() else {}
    wire = differing[0]
    given = ", ".join(f"{signal.get(w, f'wire {w}')}={first[w]}" for w in list(inputs)[:4])
    return Answer(False, f"{signal.get(wire, f'wire {wire}')} can be {first[wire]} or {second[wire]}"
                         + (f" for the same inputs ({given})" if given else ""))
