"""Circuit public-input arity vs the deployed verifier's. (#3707)

`vkMatch` proves the deployed key is the audited circuit's. It says nothing
about whether the verifier reads the right NUMBER of public signals, and the two
are independent: a verifier declaring `uint[3] _pubSignals` for a two-signal
circuit embeds exactly the audited key, passes the diff clean, and accepts a
proof over a third input the caller supplies freely.

The verifier signatures here are verbatim from snarkjs's own
`groth16 export solidityverifier`, and the arities were cross-checked against
the `nPublic` of the matching `verification_key.json`.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.zk_provenance import (
    UNKNOWN,
    circuit_public_inputs_from_source,
    run_zk_provenance,
)

#: snarkjs 0.7 Groth16 template, verbatim. Two public signals.
_MODERN_VERIFIER = (
    "contract Groth16Verifier {\n"
    "    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, "
    "uint[2] calldata _pC, uint[2] calldata _pubSignals) public view "
    "returns (bool) {\n    }\n}\n"
)

#: The pre-0.6 template, whose public-signal parameter is called `input`. A
#: verifier deployed years ago is exactly the one nobody re-derives by hand.
_LEGACY_VERIFIER = (
    "contract Verifier {\n"
    "    function verifyProof(uint[2] memory a, uint[2][2] memory b, "
    "uint[2] memory c, uint[1] memory input) public view returns (bool) {\n"
    "    }\n}\n"
)


class TestCircuitSideFromSource:
    """The no-toolchain fallback. Cross-checked against real `nPublic`: a
    Groth16 public vector is the entry template's outputs followed by the
    inputs promoted in `component main {public [...]}`."""

    def _tree(self, tmp_path: Path, text: str) -> Path:
        (tmp_path / "circuits").mkdir(parents=True, exist_ok=True)
        (tmp_path / "circuits" / "main.circom").write_text(text)
        return tmp_path

    def test_outputs_plus_public_inputs(self, tmp_path):
        # Real snarkjs nPublic for this circuit is 2.
        self._tree(tmp_path, (
            "template Mul() {\n"
            "    signal input a;\n"
            "    signal input b;\n"
            "    signal output c;\n"
            "    c <== a * b;\n"
            "}\n"
            "component main {public [a]} = Mul();\n"
        ))
        assert circuit_public_inputs_from_source(tmp_path) == 2

    def test_array_signals_are_flattened(self, tmp_path):
        # Real snarkjs nPublic for this circuit is 5 (out[3] + two public ins).
        self._tree(tmp_path, (
            "template Arr() {\n"
            "    signal input x;\n"
            "    signal input y;\n"
            "    signal output o[3];\n"
            "}\n"
            "component main {public [x, y]} = Arr();\n"
        ))
        assert circuit_public_inputs_from_source(tmp_path) == 5


class TestOrchestrator:
    def _tree(self, tmp_path: Path, circuit: str, verifier: str) -> Path:
        (tmp_path / "circuits").mkdir(parents=True, exist_ok=True)
        (tmp_path / "circuits" / "main.circom").write_text(circuit)
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Groth16Verifier.sol").write_text(verifier)
        return tmp_path

    _CIRCUIT_2 = (
        "template Mul() {\n"
        "    signal input a;\n"
        "    signal input b;\n"
        "    signal output c;\n"
        "    c <== a * b;\n"
        "}\n"
        "component main {public [a]} = Mul();\n"
    )

    def test_a_mismatch_is_reported_with_no_toolchain(self, tmp_path):
        # Both sides are readable from source, so this half of 16.6 is decided
        # even on a machine with neither circom nor snarkjs.
        three = _MODERN_VERIFIER.replace(
            "uint[2] calldata _pubSignals", "uint[3] calldata _pubSignals")
        repo = self._tree(tmp_path, self._CIRCUIT_2, three)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.circuitPublicInputs == 2
        assert prov.verifierPublicInputs == 3
        assert prov.publicInputMatch is False

    def test_a_matching_pair_is_true(self, tmp_path):
        repo = self._tree(tmp_path, self._CIRCUIT_2, _MODERN_VERIFIER)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.publicInputMatch is True


    def test_the_arity_verdict_survives_a_degraded_run(self, tmp_path):
        # A degraded VK reproduction must not take the arity check down with
        # it: only one of the two halves was actually blocked.
        repo = self._tree(tmp_path, self._CIRCUIT_2, _MODERN_VERIFIER)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.degraded is True
        assert prov.vkMatch == UNKNOWN
        assert prov.publicInputMatch is True
