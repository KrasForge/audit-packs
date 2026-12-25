"""Multi-format infra source loader for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

import os
import re
from pathlib import Path

from audit_packs.sol_scan import SKIP_DIRS, SKIP_PATH_SEGMENTS, SourceFile

SUFFIXES: tuple[str, ...] = (".yaml", ".yml", ".json", ".rego", ".tf", ".rs")

K8S_MARKER_RE = re.compile(
    r"\b(?:apiVersion|CiliumNetworkPolicy|CiliumClusterwideNetworkPolicy|"
    r"NetworkPolicy|ClusterRole|ClusterRoleBinding|Deployment|StatefulSet|"
    r"DaemonSet|securityContext|hostPath|endpointSelector)\b"
)
DOCKERFILE_MARKER_RE = re.compile(r"^\s*FROM\s+\S+", re.MULTILINE | re.IGNORECASE)


def _is_dockerfile(name: str) -> bool:
    low = name.lower()
    return low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile")


def load_program(program_dir: Path) -> list[SourceFile]:
    root = Path(program_dir).resolve()
    allowed = {s.lower() for s in SUFFIXES}
    out: list[SourceFile] = []
    if not root.is_dir():
        return out

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and d.lower() not in SKIP_PATH_SEGMENTS
        )
        for name in sorted(filenames):
            if Path(name).suffix.lower() in allowed or _is_dockerfile(name):
                candidates.append(Path(dirpath) / name)

    for path in sorted(candidates):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.append(SourceFile(path=rel, text=text))
    return out
