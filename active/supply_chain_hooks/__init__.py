"""Supply-Chain Build & Install Hook Security Pack v2 (``pack-supply-chain-hooks-v2``, BASANOS-231).

Extends ``UNK_DeadDrop`` build-time detonation detection across polyglot
package ecosystems:
- Rust ``build.rs`` and procedural-macro outbound socket / obfuscated hooks
- Python ``setup.py`` / ``cmdclass`` install-hook exfiltration & obfuscated exec
- npm ``package.json`` lifecycle hooks (``preinstall``/``install``/``postinstall``)
  and referenced scripts
- Cross-ecosystem ``/proc/self/environ`` and developer-credential harvesting
"""

from __future__ import annotations

from pathlib import Path

PACK_ID = "pack-supply-chain-hooks-v2"
PACK_NAME = "supply_chain_hooks"


def brief_path() -> Path:
    """Absolute path to this pack's specialist auditor brief (``BRIEF.md``)."""
    return Path(__file__).resolve().parent / "BRIEF.md"


def load_brief() -> str:
    """Return the specialist auditor brief text."""
    return brief_path().read_text(encoding="utf-8")


def rules_path() -> Path:
    """Absolute path to this pack's declarative ``logos.datalog-check-v1`` rules."""
    return Path(__file__).resolve().parent / "rules.dl"
