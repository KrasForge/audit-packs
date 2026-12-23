"""Every pack exposes the same skeleton, so core can drive any of them alike."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from importlib import import_module, metadata
from pathlib import Path

import pytest
from audit_core.pack_api import (
    ACTIVE_PACKS,
    COLD_PACKS,
    ENTRY_POINT_GROUP,
    PACK_BRIDGE_API,
    installed_packs,
)

from audit_packs import registry

ROOT = Path(__file__).resolve().parent.parent
MODULES = ("artefacts", "cli", "detectors", "exploit", "findings", "fingerprint",
           "source", "taxonomy", "threat_model", "toolspec")
PACKAGES = ("checks", "dynamic", "integrations")
PACKS = [d.name for d in registry.ALL]


def test_the_tree_the_registry_and_core_agree() -> None:
    on_disk = {t: {p.name for p in (ROOT / t).iterdir() if (p / "__init__.py").is_file()}
               for t in ("active", "cold")}
    assert on_disk == {"active": set(ACTIVE_PACKS), "cold": set(COLD_PACKS)}
    assert {(d.name, d.tier) for d in registry.ALL} == {
        (name, tier) for tier, names in on_disk.items() for name in names}
    assert {e.name for e in metadata.entry_points(group=ENTRY_POINT_GROUP)} == set(PACKS)
    assert set(installed_packs()) == set(PACKS)


def test_the_lock_is_current_and_pins_the_bridge_contract() -> None:
    lock = tomllib.loads((ROOT / "pack-lock.toml").read_text())
    assert lock["pack_bridge_api"] == PACK_BRIDGE_API == "v1"
    assert set(lock["packs"]) == set(PACKS)
    done = subprocess.run([sys.executable, ROOT / "scripts" / "lock.py", "--check"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("name", PACKS)
def test_skeleton(name: str) -> None:
    for module in MODULES:
        import_module(f"audit_packs.{name}.{module}")
    for package in PACKAGES:
        assert hasattr(import_module(f"audit_packs.{name}.{package}"), "__path__")
    artefacts = import_module(f"audit_packs.{name}.artefacts")
    assert "findings.json" in artefacts.ARTEFACTS
    assert (artefacts.templates_root() / "findings.json").is_file()
    assert callable(import_module(f"audit_packs.{name}.cli").register)
    assert callable(import_module(f"audit_packs.{name}.detectors").all_detectors)


@pytest.mark.parametrize("desc", registry.ALL, ids=lambda d: d.name)
def test_every_pack_can_earn_a_receipt(desc) -> None:
    assert any(r.kind == "dynamic" for r in desc.runners)
    for runner in desc.runners:
        assert any("{test}" in a for a in runner.argv), "a runner must select one test"
        for pattern in (runner.passed, runner.executed):
            assert "{test}" in pattern, "a pattern that names no test proves nothing"
            re.compile(pattern.replace("{test}", "poc"))
