"""ink! tool integrations.

Importing this package registers every wrapped tool's :class:`ToolSpec`, so
``ink-doctor`` sees the full set.
"""

from __future__ import annotations

from audit_packs.ink.dynamic import run as _drink_run  # noqa: F401  (registers ToolSpec)
from audit_packs.ink.integrations import build, cargo_audit  # noqa: F401
