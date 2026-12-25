"""Shared hook analyzers and Datalog fact extraction for ``pack-supply-chain-hooks-v2``."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from audit_packs.supply_chain_hooks.detectors import DetectorContext

from audit_packs.sol_scan import SourceFile, blank_c_like, blank_python_comments, line_of

_NPM_LIFECYCLE_KEYS = frozenset({
    "preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly",
})

# ── Rust build.rs & proc-macro patterns ──────────────────────────────────────

_RUST_PROCMACRO_RE = re.compile(
    r"#\[\s*proc_macro(?:_derive|_attribute)?\b|\bproc_macro::TokenStream\b"
)
_RUST_NET_SHELL_RE = re.compile(
    r"\b(?:TcpStream|UdpSocket|ToSocketAddrs|SocketAddr|std::net)\b"
    r"|\blibc::(?:socket|connect|sendto)\b"
    r"|\b(?:reqwest|ureq|hyper|surf)::"
    r"|\bCommand::new\s*\(\s*(?:\"|\w*)"
    r"(?:curl|wget|nc|ncat|bash|sh|zsh|dash|python|python3|powershell|cmd)\b"
    r"|\bCommand::new\s*\(\s*(?:&?\s*(?:cmd|bin|prog|decoded|shell)\b)",
)
_RUST_OBFUSCATION_RE = re.compile(
    r"(?:String::from_utf8(?:_lossy)?|str::from_utf8)\s*\([\s\S]{0,160}(?:\^|xor|map\s*\(\||b64|base64|decode|rot|rev)"
    r"|\b(?:base64|hex)::decode\b"
    r"|(?:&\s*\[\s*(?:0x[0-9a-fA-F]{2}|\d{2,3})\s*(?:,\s*(?:0x[0-9a-fA-F]{2}|\d{2,3})\s*){5,}\])[\s\S]{0,200}(?:\^|from_utf8|connect|Command)"
    r"|b\"(?:\\x[0-9a-fA-F]{2}){4,}\"",
)

# ── Python setup.py patterns ─────────────────────────────────────────────────

_PY_NET_SHELL_RE = re.compile(
    r"\bsocket\.(?:socket|create_connection|connect)\b"
    r"|\.connect\s*\(\s*\("
    r"|\burllib\.request\.(?:urlopen|Request)\b"
    r"|\brequests\.(?:get|post|put|request)\b"
    r"|\bhttpx\.(?:get|post|request)\b"
    r"|\bhttp\.client\.(?:HTTPConnection|HTTPSConnection)\b"
    r"|\b(?:os\.system|os\.popen)\s*\("
    r"|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^\n]*(?:curl|wget|sh|bash|nc|python|/dev/tcp)",
    re.IGNORECASE,
)
_PY_OBFUSCATION_RE = re.compile(
    r"\b(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex|marshal\.loads)\s*\("
    r"|\b(?:exec|eval|compile|__import__)\s*\([\s\S]{0,120}(?:decode|b64|chr|join|bytes|fromhex|decompress|getattr)"
    r"|(?:chr\s*\(\s*\d+\s*\)\s*\+\s*){3,}",
)

# ── npm lifecycle hook & JS/SH script patterns ───────────────────────────────

_NPM_INLINE_NET_SHELL_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|powershell|Invoke-WebRequest|iwr)\b"
    r"|/dev/tcp/"
    r"|\|\s*(?:sh|bash|zsh|dash|node|python|python3)\b"
    r"|\b(?:sh|bash)\s+-c\b"
    r"|\bnode\s+-e\b",
    re.IGNORECASE,
)
_NPM_INLINE_OBFUSCATION_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode)\b"
    r"|\bBuffer\.from\s*\([^)]*base64"
    r"|\b(?:atob|eval)\s*\("
    r"|\bString\.fromCharCode\s*\("
    r"|\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){3,}",
    re.IGNORECASE,
)
_JS_NET_SHELL_RE = re.compile(
    r"\b(?:net\.connect|net\.createConnection|new\s+net\.Socket|dgram\.createSocket)\b"
    r"|\b(?:http|https)\.(?:request|get)\s*\("
    r"|\bfetch\s*\("
    r"|\baxios\.(?:get|post|request)\s*\("
    r"|\bdns\.(?:resolve|lookup)\s*\("
    r"|\bchild_process\b[\s\S]{0,200}\b(?:exec|execSync|spawn|spawnSync)\s*\(",
)
_JS_OBFUSCATION_RE = re.compile(
    r"\bBuffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]"
    r"|\batob\s*\("
    r"|\b(?:eval|Function)\s*\("
    r"|\bString\.fromCharCode\s*\("
    r"|\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){3,}",
)

# ── Cross-ecosystem /proc/self/environ & credential harvesting ───────────────

_PROC_ENV_CRED_RE = re.compile(
    r"/proc/(?:self|\d+)/environ"
    r"|/proc/(?:self|\d+)/cmdline"
    r"|/etc/passwd|/etc/shadow"
    r"|\.?ssh/(?:id_rsa|id_ed25519|config)"
    r"|\.?aws/credentials"
    r"|\.?cargo/credentials"
    r"|\.?npmrc\b|\.?pypirc\b|\.?netrc\b|\.?kube/config"
    r"|\b(?:GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|CARGO_REGISTRY_TOKEN|PYPI_API_TOKEN)\b",
)
_BULK_ENV_READ_RE = re.compile(
    r"\b(?:std::env::vars|env::vars|os\.environ|process\.env)\b"
)


@dataclass(frozen=True)
class HookUnit:
    """One analyzed build/install hook unit."""

    unit_id: str
    ecosystem: str  # "rust" | "python" | "npm"
    file: str
    line: int
    has_outbound: bool
    has_obfuscation: bool
    reads_proc_or_creds: bool
    reasons: tuple[str, ...]


def _is_rust_build_or_procmacro(sf: SourceFile) -> bool:
    if sf.suffix != ".rs":
        return False
    name = PurePosixPath(sf.path).name
    if name == "build.rs":
        return True
    return bool(_RUST_PROCMACRO_RE.search(sf.text))


def _is_python_setup_hook(sf: SourceFile) -> bool:
    if sf.suffix != ".py":
        return False
    name = PurePosixPath(sf.path).name
    if name in ("setup.py", "build_hook.py", "hatch_build.py"):
        return True
    return bool(re.search(r"\bclass\s+\w+\s*\(\s*(?:install|develop|egg_info|build_py)\s*\)", sf.text))


def _resolve_npm_script_targets(pkg_file: SourceFile, cmd: str, source_map: dict[str, SourceFile]) -> list[SourceFile]:
    pkg_dir = PurePosixPath(pkg_file.path).parent
    targets: list[SourceFile] = []
    for token in re.findall(r"[\w./-]+\.(?:js|mjs|cjs|ts|sh|py)", cmd):
        clean = token.lstrip("./")
        candidates = [clean]
        if str(pkg_dir) != ".":
            candidates.append(str(pkg_dir / clean))
        for cand in candidates:
            if cand in source_map and source_map[cand] not in targets:
                targets.append(source_map[cand])
    return targets


def hook_units_for(ctx: DetectorContext) -> list[HookUnit]:
    cached = ctx._parse_cache.get("hook_units")
    if cached is not None:
        return cached

    units: list[HookUnit] = []
    source_map = {sf.path: sf for sf in ctx.sources}

    for sf in ctx.sources:
        # 1. Rust build.rs & proc-macros
        if _is_rust_build_or_procmacro(sf):
            code = blank_c_like(sf.text, blank_strings=False)
            outbound = bool(_RUST_NET_SHELL_RE.search(code))
            obf = bool(_RUST_OBFUSCATION_RE.search(code))
            proc_cred = bool(_PROC_ENV_CRED_RE.search(code)) or (
                bool(_BULK_ENV_READ_RE.search(code)) and (outbound or obf)
            )
            reasons: list[str] = []
            if outbound:
                reasons.append("opens outbound socket or spawns network/shell subprocess")
            if obf:
                reasons.append("decodes obfuscated byte-array/XOR/base64 payload")
            if proc_cred:
                reasons.append("reads /proc/self/environ, credentials, or bulk environment variables")
            anchor = (
                _RUST_OBFUSCATION_RE.search(code)
                or _RUST_NET_SHELL_RE.search(code)
                or _PROC_ENV_CRED_RE.search(code)
            )
            ln = line_of(sf.text, anchor.start()) if anchor else 1
            units.append(HookUnit(
                unit_id=f"{sf.path}:rust_hook",
                ecosystem="rust",
                file=sf.path,
                line=ln,
                has_outbound=outbound,
                has_obfuscation=obf,
                reads_proc_or_creds=proc_cred,
                reasons=tuple(reasons),
            ))

        # 2. Python setup.py / build hooks
        elif _is_python_setup_hook(sf):
            code = blank_python_comments(sf.text, blank_strings=False)
            outbound = bool(_PY_NET_SHELL_RE.search(code))
            obf = bool(_PY_OBFUSCATION_RE.search(code))
            proc_cred = bool(_PROC_ENV_CRED_RE.search(code)) or (
                bool(_BULK_ENV_READ_RE.search(code)) and (outbound or obf)
            )
            reasons = []
            if outbound:
                reasons.append("opens outbound socket/HTTP connection or runs shell downloader")
            if obf:
                reasons.append("decodes/executes obfuscated base64/hex/compressed payload")
            if proc_cred:
                reasons.append("reads /proc/self/environ, credentials, or bulk os.environ")
            anchor = (
                _PY_OBFUSCATION_RE.search(code)
                or _PY_NET_SHELL_RE.search(code)
                or _PROC_ENV_CRED_RE.search(code)
            )
            ln = line_of(sf.text, anchor.start()) if anchor else 1
            units.append(HookUnit(
                unit_id=f"{sf.path}:python_setup",
                ecosystem="python",
                file=sf.path,
                line=ln,
                has_outbound=outbound,
                has_obfuscation=obf,
                reads_proc_or_creds=proc_cred,
                reasons=tuple(reasons),
            ))

        # 3. npm package.json lifecycle hooks + referenced local scripts
        elif PurePosixPath(sf.path).name == "package.json":
            try:
                data = json.loads(sf.text)
            except ValueError:
                continue
            scripts = data.get("scripts")
            if not isinstance(scripts, dict):
                continue
            for hook_name, cmd in sorted(scripts.items()):
                if hook_name not in _NPM_LIFECYCLE_KEYS or not isinstance(cmd, str):
                    continue
                outbound = bool(_NPM_INLINE_NET_SHELL_RE.search(cmd))
                obf = bool(_NPM_INLINE_OBFUSCATION_RE.search(cmd))
                proc_cred = bool(_PROC_ENV_CRED_RE.search(cmd))

                # Follow any local script referenced by the lifecycle hook
                for target_sf in _resolve_npm_script_targets(sf, cmd, source_map):
                    t_code = (
                        blank_c_like(target_sf.text, blank_strings=False)
                        if target_sf.suffix in (".js", ".mjs", ".cjs", ".ts")
                        else target_sf.text
                    )
                    if _JS_NET_SHELL_RE.search(t_code) or _NPM_INLINE_NET_SHELL_RE.search(t_code):
                        outbound = True
                    if _JS_OBFUSCATION_RE.search(t_code) or _NPM_INLINE_OBFUSCATION_RE.search(t_code):
                        obf = True
                    if _PROC_ENV_CRED_RE.search(t_code) or (
                        _BULK_ENV_READ_RE.search(t_code) and (outbound or obf)
                    ):
                        proc_cred = True

                reasons = []
                if outbound:
                    reasons.append(f"npm `{hook_name}` hook invokes outbound network/socket or shell downloader")
                if obf:
                    reasons.append(f"npm `{hook_name}` hook decodes/executes obfuscated base64/eval payload")
                if proc_cred:
                    reasons.append(f"npm `{hook_name}` hook reads /proc/self/environ, credentials, or process.env")

                m_key = re.search(rf'"{re.escape(hook_name)}"\s*:', sf.text)
                ln = line_of(sf.text, m_key.start()) if m_key else 1
                units.append(HookUnit(
                    unit_id=f"{sf.path}:scripts.{hook_name}",
                    ecosystem="npm",
                    file=sf.path,
                    line=ln,
                    has_outbound=outbound,
                    has_obfuscation=obf,
                    reads_proc_or_creds=proc_cred,
                    reasons=tuple(reasons),
                ))

    ctx._parse_cache["hook_units"] = units
    return units


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-supply-chain-hooks-v2/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "rust_build_hook": [],
        "python_setup_hook": [],
        "npm_lifecycle_hook": [],
        "has_outbound_net_or_shell": [],
        "has_obfuscated_payload": [],
        "reads_proc_environ_or_creds": [],
    }

    for u in hook_units_for(ctx):
        if u.ecosystem == "rust":
            facts["rust_build_hook"].append([u.unit_id])
        elif u.ecosystem == "python":
            facts["python_setup_hook"].append([u.unit_id])
        elif u.ecosystem == "npm":
            facts["npm_lifecycle_hook"].append([u.unit_id])

        if u.has_outbound:
            facts["has_outbound_net_or_shell"].append([u.unit_id])
        if u.has_obfuscation:
            facts["has_obfuscated_payload"].append([u.unit_id])
        if u.reads_proc_or_creds:
            facts["reads_proc_environ_or_creds"].append([u.unit_id])

    return {k: v for k, v in facts.items() if v}
