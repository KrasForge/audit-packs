"""Golden tests for ``circom_scan``, the toolchain-free circuit pass. (#3705)

The ``add-detector`` contract, per shape: the bad circuit fires exactly its own
shape and the good one — the same surface with the constraint present — is
silent. On top of that, #3705's acceptance: a sound reference circuit built from
the circomlib primitives produces **zero** findings. Per #3701's anti-goal a
shape that cannot clear that does not ship; it is not loosened until something
appears.
"""

from __future__ import annotations

import pytest
from audit_packs.circom.scan import (
    fold_into_static_analysis,
    scan_findings,
    scan_repo,
)

_HDR = "pragma circom 2.0.0;\n"

GOLDEN: dict[str, dict[str, str]] = {
    "circom-unconstrained-assignment": {
        "bad": _HDR + """
template Square() {
    signal input x;
    signal output y;
    y <-- x * x;
}
component main = Square();
""",
        "good": _HDR + """
template Square() {
    signal input x;
    signal output y;
    y <-- x * x;
    y === x * x;
}
component main = Square();
""",
    },
    "circom-assert-not-constraint": {
        "bad": _HDR + """
template Bounded() {
    signal input v;
    signal output out;
    assert(v != 0);
    out <== v * 2;
}
component main = Bounded();
""",
        # An assert over a template PARAMETER is an instantiation guard.
        "good": _HDR + """
template Bounded(n) {
    assert(n > 0);
    signal input v;
    signal output out;
    out <== v * n;
}
component main = Bounded(2);
""",
    },
    "circom-missing-range-check": {
        "bad": _HDR + """
template AgeCheck() {
    signal input age;
    signal output ok;
    component lt = LessThan(8);
    lt.in[0] <== age;
    lt.in[1] <== 18;
    ok <== lt.out;
}
component main = AgeCheck();
""",
        "good": _HDR + """
template AgeCheck() {
    signal input age;
    signal output ok;
    component rc = Num2Bits(8);
    rc.in <== age;
    component lt = LessThan(8);
    lt.in[0] <== age;
    lt.in[1] <== 18;
    ok <== lt.out;
}
component main = AgeCheck();
""",
    },
    "circom-unconstrained-division": {
        "bad": _HDR + """
template Div() {
    signal input a;
    signal input b;
    signal output q;
    q <-- a / b;
    q * b === a;
}
component main = Div();
""",
        "good": _HDR + """
template Div() {
    signal input a;
    signal input b;
    signal output q;
    signal binv;
    binv <-- 1 / b;
    binv * b === 1;
    q <-- a / b;
    q * b === a;
}
component main = Div();
""",
    },
    "circom-public-signal-unconstrained": {
        "bad": _HDR + """
template Vote() {
    signal input choice;
    signal input voter;
    signal output out;
    out <== choice * choice;
}
component main {public [voter]} = Vote();
""",
        "good": _HDR + """
template Vote() {
    signal input choice;
    signal input voter;
    signal output out;
    signal bound;
    out <== choice * choice;
    bound <== voter * voter;
}
component main {public [voter]} = Vote();
""",
    },
}

# A second bad/good pair for the range shape's other sub-case: a 254-bit
# decomposition aliases the BN254 field unless AliasCheck pins it.
WIDE_N2B_BAD = _HDR + """
template Decompose() {
    signal input in;
    signal output out[254];
    component n2b = Num2Bits(254);
    n2b.in <== in;
    for (var i = 0; i < 254; i++) {
        out[i] <== n2b.out[i];
    }
}
component main = Decompose();
"""
WIDE_N2B_GOOD = _HDR + """
template Decompose() {
    signal input in;
    signal output out[254];
    component ac = AliasCheck();
    component n2b = Num2Bits(254);
    n2b.in <== in;
    for (var i = 0; i < 254; i++) {
        out[i] <== n2b.out[i];
        ac.in[i] <== n2b.out[i];
    }
}
component main = Decompose();
"""

# The circomlib primitives (bitify.circom, comparators.circom, aliascheck.circom,
# gates.circom, mux1.circom), transcribed. Sound by construction; every shape
# must stay silent on them.
CIRCOMLIB = _HDR + """
template Num2Bits(n) {
    signal input in;
    signal output out[n];
    var lc1=0;

    var e2=1;
    for (var i = 0; i<n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] -1 ) === 0;
        lc1 += out[i] * e2;
        e2 = e2+e2;
    }

    lc1 === in;
}

template Num2Bits_strict() {
    signal input in;
    signal output out[254];

    component aliasCheck = AliasCheck();
    component n2b = Num2Bits(254);
    in ==> n2b.in;

    for (var i=0; i<254; i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> aliasCheck.in[i];
    }
}

template Bits2Num(n) {
    signal input in[n];
    signal output out;
    var lc1=0;

    var e2 = 1;
    for (var i = 0; i<n; i++) {
        lc1 += in[i] * e2;
        e2 = e2 + e2;
    }

    lc1 ==> out;
}

template AliasCheck() {
    signal input in[254];

    component  compConstant = CompConstant(-1);

    for (var i=0; i<254; i++) in[i] ==> compConstant.in[i];

    compConstant.out === 0;
}

template IsZero() {
    signal input in;
    signal output out;

    signal inv;

    inv <-- in!=0 ? 1/in : 0;

    out <== -in*inv +1;
    in*out === 0;
}

template IsEqual() {
    signal input in[2];
    signal output out;

    component isz = IsZero();

    in[1] - in[0] ==> isz.in;

    isz.out ==> out;
}

template ForceEqualIfEnabled() {
    signal input enabled;
    signal input in[2];

    component isz = IsZero();

    in[1] - in[0] ==> isz.in;

    (1 - isz.out)*enabled === 0;
}

template LessThan(n) {
    assert(n <= 252);
    signal input in[2];
    signal output out;

    component n2b = Num2Bits(n+1);

    n2b.in <== in[0]+ (1<<n) - in[1];

    out <== 1-n2b.out[n];
}

template LessEqThan(n) {
    signal input in[2];
    signal output out;

    component lt = LessThan(n);

    lt.in[0] <== in[0];
    lt.in[1] <== in[1]+1;
    lt.out ==> out;
}

template GreaterThan(n) {
    signal input in[2];
    signal output out;

    component lt = LessThan(n);

    lt.in[0] <== in[1];
    lt.in[1] <== in[0];
    lt.out ==> out;
}

template GreaterEqThan(n) {
    signal input in[2];
    signal output out;

    component lt = LessThan(n);

    lt.in[0] <== in[1];
    lt.in[1] <== in[0]+1;
    lt.out ==> out;
}

template XOR() {
    signal input a;
    signal input b;
    signal output out;

    out <== a + b - 2*a*b;
}

template AND() {
    signal input a;
    signal input b;
    signal output out;

    out <== a*b;
}

template MultiMux1(n) {
    signal input c[n][2];
    signal input s;
    signal output out[n];

    for (var i=0; i<n; i++) {
        out[i] <== (c[i][1] - c[i][0])*s + c[i][0];
    }
}
"""


def _shapes(src: str, path: str = "circuits/main.circom") -> set[str]:
    return {f.detector for f in scan_findings([(path, src)])}


@pytest.mark.parametrize("shape", sorted(GOLDEN))
def test_bad_fixture_fires_exactly_its_own_shape(shape: str) -> None:
    findings = scan_findings([("circuits/main.circom", GOLDEN[shape]["bad"])])
    assert {f.detector for f in findings} == {shape}
    assert all(f.description.startswith("[zk-circuit] ") for f in findings)
    assert all(f.severity == "high" for f in findings)
    assert all(f.line > 0 for f in findings)


@pytest.mark.parametrize("shape", sorted(GOLDEN))
def test_good_fixture_is_silent(shape: str) -> None:
    assert _shapes(GOLDEN[shape]["good"]) == set()


def test_wide_decomposition_without_alias_check_fires_the_range_shape() -> None:
    assert _shapes(WIDE_N2B_BAD) == {"circom-missing-range-check"}
    assert _shapes(WIDE_N2B_GOOD) == set()


def test_the_circomlib_reference_set_produces_zero_findings() -> None:
    assert scan_findings([("circomlib/primitives.circom", CIRCOMLIB)]) == []


def test_a_circomlib_primitive_as_the_entry_point_stays_silent() -> None:
    # LessThan's inputs reach Num2Bits, which is the range check itself; IsEqual
    # binds both public inputs through IsZero.
    for main in ("component main = LessThan(8);",
                 "component main {public [in]} = IsEqual();"):
        assert scan_findings([("c.circom", CIRCOMLIB + main + "\n")]) == []


def test_findings_anchor_to_the_offending_line() -> None:
    [f] = scan_findings(
        [("circuits/main.circom", GOLDEN["circom-unconstrained-assignment"]["bad"])])
    src_lines = GOLDEN["circom-unconstrained-assignment"]["bad"].splitlines()
    assert "<--" in src_lines[f.line - 1]


def test_a_commented_out_assignment_is_not_read() -> None:
    src = _HDR + """
template T() {
    signal input x;
    signal output y;
    // y <-- x * x;
    y <== x * x;
}
"""
    assert _shapes(src) == set()


def test_solidity_rows_are_ignored() -> None:
    # scan_all.run_findings hands every pass's callers' corpus through; a
    # Solidity row must never be parsed as a circuit.
    sol = "contract C { function f() public { assert(msg.sender != address(0)); } }"
    assert scan_findings([("src/C.sol", sol)]) == []


@pytest.mark.parametrize("bad_input", [
    None, 42, "text", [None], [("a.circom",)], [("a.circom", None)],
    [(1, 2, 3)], [("a.circom", b"bytes")],
])
def test_malformed_input_does_not_crash(bad_input) -> None:
    assert scan_findings(bad_input) == []  # type: ignore[arg-type]


def test_fold_into_static_analysis() -> None:
    findings = scan_findings(
        [("c.circom", GOLDEN["circom-unconstrained-division"]["bad"])])
    data = fold_into_static_analysis(None, findings)
    [run] = [r for r in data["runs"] if r["tool"] == "circom-scan"]
    assert run["command"] == "audit-core circom-scan"
    assert [f["detector"] for f in run["findings"]] == [
        "circom-unconstrained-division"]
    # Re-running replaces the row rather than stacking a duplicate (#3290).
    again = fold_into_static_analysis(data, findings)
    assert sum(r["tool"] == "circom-scan" for r in again["runs"]) == 1
    # A malformed existing artefact degrades to a fresh one.
    assert fold_into_static_analysis("junk", [])["runs"][0]["tool"] == "circom-scan"  # type: ignore[arg-type]


def test_scan_repo_reads_the_targets_circuits_not_vendored_ones(tmp_path) -> None:
    bad = GOLDEN["circom-unconstrained-assignment"]["bad"]
    (tmp_path / "circuits").mkdir()
    (tmp_path / "circuits" / "main.circom").write_text(bad)
    vendored = tmp_path / "node_modules" / "circomlib" / "circuits"
    vendored.mkdir(parents=True)
    (vendored / "bad.circom").write_text(bad)
    findings = scan_repo(tmp_path)
    assert {f.file for f in findings} == {"circuits/main.circom"}


def test_scan_repo_on_a_tree_with_no_circuit_is_empty(tmp_path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "C.sol").write_text("contract C {}")
    assert scan_repo(tmp_path) == []


# ── pack-owned circom-scan stays isolated from EVM scan_all (#3964) ─────────

def test_evm_scan_all_does_not_include_pack_circom_scan() -> None:
    from audit_core.phases.p3_automated_triage.scan_all import registered_tools

    assert "circom-scan" not in registered_tools()


# ── one shape vocabulary, shared with the pack (#3706) ──────────────────────

def test_every_pack_check_has_exactly_one_p3_shape() -> None:
    from audit_packs.circom.checks import load
    from audit_packs.circom.detectors import all_detectors
    from audit_packs.circom.taxonomy import CATEGORIES, SCAN_SHAPES

    load()
    assert {d.category for d in all_detectors()} == set(SCAN_SHAPES)
    assert set(SCAN_SHAPES) <= set(CATEGORIES)
    assert set(SCAN_SHAPES.values()) == set(GOLDEN)


def test_circomspect_supersedes_the_pattern_checks_only_on_full_coverage() -> None:
    from audit_packs.circom.checks import run_findings
    from audit_packs.circom.detectors import DetectorContext

    ctx = DetectorContext.from_sources(
        __import__("pathlib").Path("."),
        [("c.circom", GOLDEN["circom-unconstrained-assignment"]["bad"])])
    alone = run_findings(ctx)
    assert [f["category"] for f in alone["findings"]] == ["under-constrained"]

    full = run_findings(ctx, tools=[{"tool": "circomspect", "ran": True, "ok": True}])
    assert full["findings"] == []

    partial = run_findings(ctx, tools=[{
        "tool": "circomspect", "ran": True, "ok": True,
        "coverageLimitation": "P1000: include not found"}])
    assert [f["category"] for f in partial["findings"]] == ["under-constrained"]

    errored = run_findings(ctx, tools=[{"tool": "circomspect", "ran": True, "ok": False}])
    assert [f["category"] for f in errored["findings"]] == ["under-constrained"]


def test_the_p2_attack_tree_leaf_names_the_detector() -> None:
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        _PROTOCOL_TEMPLATES,
    )

    _ptype, root = _PROTOCOL_TEMPLATES["zk-exploit"]
    [leaf] = [c for c in root.children if c.goal.startswith("Under-constrained circuit")]
    assert "circom_scan" in leaf.description


def test_fold_into_static_analysis_writes_circom_scan_row(tmp_path) -> None:
    (tmp_path / "circuits").mkdir()
    (tmp_path / "circuits" / "main.circom").write_text(
        GOLDEN["circom-unconstrained-division"]["bad"])
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    [row] = [r for r in data["runs"] if r["tool"] == "circom-scan"]
    assert [f["detector"] for f in row["findings"]] == ["circom-unconstrained-division"]
    assert row["status"] == "ok"
