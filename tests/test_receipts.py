"""A pack hit is validated by a real cargo run, and by nothing short of it."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from audit_core.pack_bridge import finding_by_id, route_findings
from audit_core.pack_receipt import judge_output, run_poc

from audit_packs import registry

FINDING = {"detector": "missing-signer", "category": "missing-signer-check",
           "severity": "high", "confidence": 0.9, "message": "no signer check",
           "file": "src/lib.rs", "line": 3, "instruction": "withdraw"}
FID = "solana-001-missing-signer"


def _program(tmp_path: Path) -> Path:
    prog = tmp_path / "prog"
    (prog / "src").mkdir(parents=True)
    (prog / "Cargo.toml").write_text(
        '[package]\nname = "p"\nversion = "0.1.0"\nedition = "2021"\n')
    (prog / "src" / "lib.rs").write_text(
        "#[test]\nfn poc_drain() { assert_eq!(1 + 1, 2); }\n"
        "#[test]\nfn poc_fails() { assert!(false); }\n")
    return prog


def _p6(out: Path, name: str) -> dict:
    return json.loads((out / "p6_exploit_development" / name).read_text())


@pytest.mark.skipif(not shutil.which("cargo"), reason="needs cargo")
def test_only_a_passing_named_poc_validates_and_tampering_voids_it(tmp_path) -> None:
    prog, out = _program(tmp_path), tmp_path / "out"
    payload = {"findings": [FINDING]}
    raw = finding_by_id(payload, "solana", FID)
    assert raw is not None

    def attempt(test: str) -> dict:
        return run_poc("solana", prog, raw, finding_id=FID, test=test,
                       poc=prog / "src" / "lib.rs", output_dir=out)

    # Matching no test exits 0 under cargo. That is not a proof.
    assert not attempt("poc_typo")["ok"]
    assert not attempt("poc_fails")["ok"]
    route_findings(payload, pack="solana", output_dir=out, program=prog)
    assert _p6(out, "validated-findings.json")["findings"] == []
    assert [c["id"] for c in _p6(out, "exploit-candidates.json")["candidates"]] == [FID]

    done = attempt("poc_drain")
    assert done["ok"], done["reason"]
    route_findings(payload, pack="solana", output_dir=out, program=prog)
    (proven,) = _p6(out, "validated-findings.json")["findings"]
    assert proven["receipt"]["runner"] == "solana-dynamic"
    assert _p6(out, "exploit-candidates.json")["candidates"] == []

    lib = prog / "src" / "lib.rs"
    lib.write_text(lib.read_text() + "// edited after the run\n")
    route_findings(payload, pack="solana", output_dir=out, program=prog)
    assert _p6(out, "validated-findings.json")["findings"] == []
    (cand,) = _p6(out, "exploit-candidates.json")["candidates"]
    assert "changed since it was run" in cand["notValidatedReason"]


@pytest.mark.parametrize("pack,good,bad", [
    ("solana", "test a::poc ... ok", "test a::poc_more ... ok"),
    ("cairo", "[PASS] p::tests::poc (l1_gas: 0)", "[FAIL] p::tests::poc"),
    ("move", "[ PASS    ] 0x1::m::poc", "[ FAIL    ] 0x1::m::poc"),
    ("circom", "ok 1 Multiplier poc", "not ok 1 Multiplier poc"),
    ("sway", "      test poc ... ok (1ms, 5 gas)", "      test poc ... FAILED (1ms)"),
    ("cardano", '"title": "poc",\n "status": "pass"', '"title": "poc",\n "status": "fail"'),
    ("ton", "    ✓ poc (12 ms)", "    ✕ poc (12 ms)"),
])
def test_runner_patterns(pack: str, good: str, bad: str) -> None:
    runner = next(d for d in registry.ALL if d.name == pack).runners[0]
    assert judge_output(runner, "poc", 0, good) == ""
    assert judge_output(runner, "poc", 0, bad) != ""
    assert judge_output(runner, "poc", 0, "") != ""
    assert judge_output(runner, "poc", 1, good) != ""


def test_kani_pattern_reads_the_named_harness() -> None:
    runner = next(r for r in registry.solana.runners if r.kind == "prove")
    ok = "Checking harness m::poc...\n...\nVERIFICATION:- SUCCESSFUL\n"
    assert judge_output(runner, "poc", 0, ok) == ""
    assert judge_output(runner, "poc", 0, ok.replace("SUCCESSFUL", "FAILED")) != ""
    assert judge_output(runner, "other", 0, ok) != ""
