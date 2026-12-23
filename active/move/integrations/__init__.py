"""Move tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec`, so
``move-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_packs.move import prover as formal_prover  # noqa: F401  (registers ToolSpec)
from audit_packs.move.dynamic import prover  # noqa: F401  (registers ToolSpec)
from audit_packs.move.integrations import build, move_analyzer  # noqa: F401
