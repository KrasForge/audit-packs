"""Multi-language source loader and surface markers for ``pack-agentic-intrusion-v1``."""

from __future__ import annotations

import os
import re
from pathlib import Path

from audit_packs.sol_scan import SKIP_DIRS, SKIP_PATH_SEGMENTS, SourceFile, load_files

SUFFIXES: tuple[str, ...] = (
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".java",
    ".kt",
    ".go",
    ".rs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".conf",
    ".properties",
    ".env",
    ".map",
)

SPECIAL_FILENAMES: frozenset[str] = frozenset({
    "dockerfile",
    ".env",
    ".env.local",
    ".env.prod",
    ".env.production",
    "nginx.conf",
})

SPEC_EXPOSURE_MARKER_RE = re.compile(
    r"(?:productionBrowserSourceMaps|sourcemap|source-map|/swagger\.json|/openapi\.json|"
    r"/v3/api-docs|/actuator|introspection|graphiql|playground)",
    re.IGNORECASE,
)
ERROR_ORACLE_MARKER_RE = re.compile(
    r"(?:traceback\.format_exc|include-stacktrace|err\.stack|error\.stack|ExceptionHandler|"
    r"exception_handler|getStackTrace|serde_json|sqlMessage|PrismaClientKnownRequestError)",
    re.IGNORECASE,
)
JWT_AUTH_MARKER_RE = re.compile(
    r"\b(?:jwt\.decode|jwt\.verify|jsonwebtoken|PyJWT|jose|oidc|jwks|client_secret|jku|x5u)\b",
    re.IGNORECASE,
)
TOKEN_SECRET_MARKER_RE = re.compile(
    r"(?:ghp_|github_pat_|gho_|AKIA[0-9A-Z]{16}|COPY\s+\.env|ADD\s+\.env|"
    r"expires_in|expiresIn|never_expires|no_expiry|api_token|GITHUB_TOKEN)",
    re.IGNORECASE,
)
INGRESS_MARKER_RE = re.compile(
    r"(?:FastAPI\s*\(|express\s*\(|Flask\s*\(|Router::new\s*\(|gin\.Default\s*\(|"
    r"http\.NewServeMux|@RestController|server\s*\{|limit_req_zone|rateLimit|SlowApi)",
    re.IGNORECASE,
)


def load_program(program_dir: Path) -> list[SourceFile]:
    """Load in-scope source, config, Dockerfile, and ``.env`` files."""
    root = Path(program_dir).resolve()
    loaded = load_files(root, suffixes=SUFFIXES)
    seen = {sf.path for sf in loaded}
    if not root.is_dir():
        return loaded

    extras: list[SourceFile] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and d.lower() not in SKIP_PATH_SEGMENTS
        )
        for name in sorted(filenames):
            low = name.lower()
            if low in SPECIAL_FILENAMES or low.startswith("dockerfile.") or low.startswith(".env."):
                path = Path(dirpath) / name
                rel = path.relative_to(root).as_posix()
                if rel in seen:
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                seen.add(rel)
                extras.append(SourceFile(path=rel, text=text))

    return sorted([*loaded, *extras], key=lambda sf: sf.path)
