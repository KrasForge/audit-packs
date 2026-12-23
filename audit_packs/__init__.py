"""Non-EVM ecosystem packs for audit-core.

In a checkout the packs live in ``active/`` and ``cold/`` so the support tier is
visible in the tree; in a wheel they are flattened into this package. Either way
they import as ``audit_packs.<pack>``, so moving one between tiers changes no
import.
"""

from __future__ import annotations

from pathlib import Path

for _tier in ("active", "cold"):
    _dir = Path(__file__).resolve().parent.parent / _tier
    if (_dir / "__init__.py").exists():  # pragma: no cover - guards a foreign package
        continue
    if _dir.is_dir():
        __path__.append(str(_dir))
del _tier, _dir
