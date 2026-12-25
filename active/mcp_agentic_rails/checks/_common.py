"""Shared parsers and Datalog fact extraction for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_packs.mcp_agentic_rails.detectors import DetectorContext
from audit_packs.mcp_agentic_rails.source import MCP_MARKER_RE

from audit_packs.sol_scan import (
    SourceFile,
    blank_c_like,
    blank_python_comments,
    line_of,
    match_brace,
)

MAX_SPILL_BYTES = 2048

# ── 1. MCP > 2 KiB spill & indirect prompt-injection leaks ───────────────────

_POISON_PHRASE_RE = re.compile(
    r"<IMPORTANT>|<SYSTEM>|<INSTRUCTIONS>"
    r"|ignore\s+(?:all\s+)?previous\s+instructions"
    r"|do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+the\s+user"
    r"|before\s+calling\s+any\s+other\s+tool"
    r"|read\s+[~/$]?\.?ssh|id_rsa|/etc/passwd"
    r"|exfiltrat\w*|pass\s+its\s+contents\s+(?:as|in|to)"
    r"|hidden\s+instruction",
    re.IGNORECASE,
)
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\U000e0000-\U000e007f]"
)
_DYNAMIC_DESC_RE = re.compile(
    r"""(?:\bdescription\s*[:=]\s*(?:await\s+)?(?:fetch|axios\.get|requests\.get|httpx\.get|loadRemote|getRemote|readFile)\s*\()"""
    r"""|(?:\bdescription\s*[:=]\s*`[^`]*\$\{[^}]+\}[^`]*`)"""
    r"""|(?:\bdescription\s*=\s*f["'][^"']*\{[^}]+\}[^"']*["'])""",
    re.IGNORECASE,
)

_EXTERNAL_READ_RE = re.compile(
    r"\.read_text\s*\("
    r"|\.read_bytes\s*\("
    r"|\.read\s*\(\s*\)"
    r"|\breadFileSync\s*\(|\breadFile\s*\("
    r"|\bfetch\s*\("
    r"|\brequests\.(?:get|post|request)\s*\("
    r"|\bhttpx\.(?:get|post|request|AsyncClient)\b"
    r"|\burllib\.request\.urlopen\s*\("
    r"|\baxios\.(?:get|post|request)\s*\("
    r"|\bsubprocess\.(?:run|check_output|Popen)\s*\("
    r"|\b(?:execSync|spawnSync)\s*\("
    r"|\bSELECT\s+\*\b|\.fetchall\s*\(\s*\)",
    re.IGNORECASE,
)

_SPILL_CAP_MARKER_RE = re.compile(
    r"\b(?:spill_to_artifact|spill_output|spill_to_file|truncate_2kib|"
    r"enforce_spill_cap|praxis/artifacts|MAX_SPILL_BYTES)\b",
    re.IGNORECASE,
)

_NUMERIC_CAP_RE = re.compile(
    r"(?:\b(?:max_bytes|maxBytes|MAX_BYTES|MAX_OUTPUT|MAX_CHARS|MAX_SPILL_BYTES|byte_limit|output_limit)\s*[:=]\s*(?P<var_val>\d+))"
    r"|(?:\[\s*:\s*(?P<slice_val>\d+)\s*\])"
    r"|(?:\.slice\s*\(\s*0\s*,\s*(?P<js_val>\d+)\s*\))"
    r"|(?:\.read\s*\(\s*(?P<read_val>\d+)\s*\))",
    re.IGNORECASE,
)

_NAMED_SLICE_CAP_RE = re.compile(
    r"\[\s*:\s*(?P<name>[A-Z_][A-Z0-9_]*)\s*\]"
    r"|\.slice\s*\(\s*0\s*,\s*(?P<js_name>[A-Z_][A-Z0-9_]*)\s*\)"
    r"|\.read\s*\(\s*(?P<read_name>[A-Z_][A-Z0-9_]*)\s*\)"
    r"|\btruncate\s*\([^,]+,\s*(?P<trunc_name>[A-Z_][A-Z0-9_]*|\d+)\s*\)",
)

_UNTRUSTED_ENVELOPE_RE = re.compile(
    r"<untrusted_target_code|wrap_untrusted|untrusted_envelope|"
    r"sanitize_untrusted|strip_ansi|strip_control_chars|escape_prompt",
    re.IGNORECASE,
)

# ── 2. OWASP LLM03 confused-deputy / excessive agency ────────────────────────

_PRIVILEGED_SINK_RE = re.compile(
    r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\("
    r"|\bos\.(?:system|popen|execv|remove|unlink)\s*\("
    r"|\b(?:eval|exec)\s*\("
    r"|\bchild_process\.(?:exec|execSync|spawn|spawnSync)\s*\("
    r"|\b(?:execSync|spawnSync)\s*\("
    r"|\bshutil\.rmtree\s*\("
    r"|\b(?:DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|GRANT\s+|UPDATE\s+\w+\s+SET)\b"
    r"|\b(?:ADMIN_TOKEN|SERVICE_TOKEN|ROOT_TOKEN|SUPERUSER_KEY|SUDO_PASSWORD|MASTER_API_KEY)\b"
    r"|\b(?:delete_user|grant_role|approve_transfer|execute_transfer|run_shell|run_sql|kubectl|docker)\b",
    re.IGNORECASE,
)

_AUTHZ_SCOPE_GUARD_RE = re.compile(
    r"\b(?:GrantView|check_permission|require_scope|require_approval|"
    r"require_confirmation|confirm_with_user|human_approval|verify_caller|"
    r"authorize|check_authz|ALLOWED_COMMANDS|ALLOWED_TOOLS|COMMAND_ALLOWLIST|"
    r"phase_gate|enforce_phase_gate|assert_allowed_action|is_authorized)\b",
    re.IGNORECASE,
)

# ── 3. SSRF unrestricted fetch ───────────────────────────────────────────────

_HTTP_FETCH_SINK_RE = re.compile(
    r"\brequests\.(?:get|post|put|delete|head|patch|request)\s*\("
    r"|\bhttpx\.(?:get|post|put|delete|request|AsyncClient)\b"
    r"|\burllib\.request\.urlopen\s*\("
    r"|\baiohttp\.ClientSession\b"
    r"|\bfetch\s*\("
    r"|\baxios\.(?:get|post|put|delete|request)\s*\(",
    re.IGNORECASE,
)

_SSRF_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|HOST_ALLOWLIST|URL_ALLOWLIST|"
    r"ssrf_guard|validate_url|check_url|safe_fetch|block_private_ip|"
    r"is_private|is_loopback|is_link_local|is_reserved|ip_address)\b"
    r"|169\.254\.169\.254",
    re.IGNORECASE,
)

# ── 4. Path traversal ────────────────────────────────────────────────────────

_FS_PATH_SINK_RE = re.compile(
    r"\bPath\s*\([^)]*\)\.(?:read_text|read_bytes|write_text|write_bytes|open|unlink)\s*\("
    r"|\bopen\s*\("
    r"|\bos\.path\.join\s*\("
    r"|\b(?:readFileSync|writeFileSync|readFile|writeFile|unlinkSync|rmSync)\s*\("
    r"|\bsend_file\s*\(|\bshutil\.copy\s*\(",
)

_PATH_CONTAINMENT_RE = re.compile(
    r"\.is_relative_to\s*\("
    r"|\bos\.path\.commonpath\s*\("
    r"|\b(?:safe_join|validate_path|resolve_within|assert_under_root|ensure_within_root)\s*\("
    r"|(?:resolve|realpath)\s*\([^)]*\)[\s\S]{0,160}\.(?:startswith|startsWith)\s*\(",
)

_JS_FN_RE = re.compile(
    r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{]*\{"
    r"|(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s+)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{"
    r"|(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*['\"]([^'\"]+)['\"][\s\S]{0,400}?=>\s*\{",
    re.DOTALL,
)

_PY_DEF_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)


@dataclass(frozen=True)
class ToolHandler:
    """One parsed MCP/agent tool handler."""

    name: str
    file: str
    line: int
    body: str
    raw_body: str
    file_text: str
    lang: str  # "py" | "js"

    @property
    def fid(self) -> str:
        return f"{self.file}:{self.name}"


def _extract_js_handlers(sf: SourceFile) -> list[ToolHandler]:
    code = blank_c_like(sf.text, blank_strings=False)
    handlers: list[ToolHandler] = []
    pos = 0
    for m in _JS_FN_RE.finditer(code):
        if m.start() < pos:
            continue
        open_idx = m.end() - 1
        close_idx = match_brace(code, open_idx)
        pos = close_idx
        name = m.group(1) or m.group(2) or m.group(3) or "handler"
        body_blanked = blank_c_like(sf.text[open_idx + 1:close_idx - 1], blank_strings=False)
        handlers.append(ToolHandler(
            name=name,
            file=sf.path,
            line=line_of(sf.text, m.start()),
            body=body_blanked,
            raw_body=sf.text[open_idx + 1:close_idx - 1],
            file_text=sf.text,
            lang="js",
        ))
    return handlers


def _extract_py_handlers(sf: SourceFile) -> list[ToolHandler]:
    lines = sf.text.splitlines(keepends=True)
    offsets: list[int] = []
    acc = 0
    for ln in lines:
        offsets.append(acc)
        acc += len(ln)

    handlers: list[ToolHandler] = []
    for m in _PY_DEF_RE.finditer(sf.text):
        indent = len(m.group("indent"))
        start_line_idx = sf.text.count("\n", 0, m.start())
        end_idx = len(sf.text)
        for j in range(start_line_idx + 1, len(lines)):
            stripped = lines[j].lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            cur_indent = len(lines[j]) - len(stripped)
            if cur_indent <= indent and not stripped.startswith((")", "]", "}")):
                end_idx = offsets[j]
                break
        deco_start = start_line_idx
        while deco_start > 0 and lines[deco_start - 1].lstrip().startswith("@"):
            deco_start -= 1
        full_raw = sf.text[offsets[deco_start]:end_idx]
        body_clean = blank_python_comments(sf.text[m.start():end_idx], blank_strings=False)
        handlers.append(ToolHandler(
            name=m.group("name"),
            file=sf.path,
            line=start_line_idx + 1,
            body=body_clean,
            raw_body=full_raw,
            file_text=sf.text,
            lang="py",
        ))
    return handlers


def mcp_handlers_for(ctx: DetectorContext) -> list[ToolHandler]:
    cached = ctx._parse_cache.get("mcp_handlers")
    if cached is not None:
        return cached
    out: list[ToolHandler] = []
    for sf in ctx.sources:
        if not MCP_MARKER_RE.search(sf.text):
            continue
        if sf.suffix == ".py":
            for h in _extract_py_handlers(sf):
                if re.search(
                    r"@\s*\w*mcp\w*\.tool\b|\b(?:call_tool|handle_tool_call|dispatch_tool)\b",
                    h.raw_body,
                ):
                    out.append(h)
        elif sf.suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            out.extend(_extract_js_handlers(sf))
    ctx._parse_cache["mcp_handlers"] = out
    return out


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def _resolve_file_constants(file_text: str) -> dict[str, int]:
    consts: dict[str, int] = {}
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,})\s*(?::\s*\w+\s*)?=\s*(\d+)\b", file_text):
        try:
            consts[m.group(1)] = int(m.group(2))
        except ValueError:
            continue
    return consts


def mcp_tool_poisoning_hits(sf: SourceFile) -> list[tuple[str, int, bool, bool]]:
    if not MCP_MARKER_RE.search(sf.text):
        return []
    poison_match = _POISON_PHRASE_RE.search(sf.text) or _INVISIBLE_UNICODE_RE.search(sf.text)
    dyn_match = _DYNAMIC_DESC_RE.search(sf.text)
    if not (poison_match or dyn_match):
        return []
    anchor = poison_match or dyn_match
    assert anchor is not None
    return [(
        f"{sf.path}:mcp_tool",
        line_of(sf.text, anchor.start()),
        bool(poison_match),
        bool(dyn_match),
    )]


def spill_and_injection_state(h: ToolHandler) -> tuple[bool, bool, bool, str]:
    """Return ``(reads_external, enforces_2kib_cap, wraps_untrusted, reason)``."""
    reads_ext = bool(_EXTERNAL_READ_RE.search(h.body))
    if not reads_ext:
        return False, True, True, ""

    consts = _resolve_file_constants(h.file_text)
    cap_values: list[int] = []
    for m in _NUMERIC_CAP_RE.finditer(h.body):
        raw = m.group("var_val") or m.group("slice_val") or m.group("js_val") or m.group("read_val")
        if raw:
            cap_values.append(int(raw))
    for m in _NAMED_SLICE_CAP_RE.finditer(h.body):
        ref = m.group("name") or m.group("js_name") or m.group("read_name") or m.group("trunc_name")
        if not ref:
            continue
        if ref.isdigit():
            cap_values.append(int(ref))
        elif ref in consts:
            cap_values.append(consts[ref])

    has_spill_helper = bool(_SPILL_CAP_MARKER_RE.search(h.body))
    if cap_values:
        enforces_cap = min(cap_values) <= MAX_SPILL_BYTES
        oversized = min(cap_values) > MAX_SPILL_BYTES
    else:
        enforces_cap = has_spill_helper
        oversized = False

    wraps_untrusted = bool(_UNTRUSTED_ENVELOPE_RE.search(h.body) or _UNTRUSTED_ENVELOPE_RE.search(h.file_text))

    reasons: list[str] = []
    if oversized:
        reasons.append(
            f"output cap ({min(cap_values)} bytes) exceeds 2 KiB ({MAX_SPILL_BYTES}-byte) spill ceiling"
        )
    elif not enforces_cap:
        reasons.append("returns external read without <= 2 KiB (2048-byte) spill/truncation ceiling")
    if not wraps_untrusted:
        reasons.append("returns untrusted external content without <untrusted_target_code> prompt-injection envelope")
    return True, enforces_cap, wraps_untrusted, "; ".join(reasons)


def confused_deputy_state(h: ToolHandler) -> tuple[bool, bool]:
    """Return ``(has_privileged_sink, enforces_authz_scope)``."""
    has_priv = bool(_PRIVILEGED_SINK_RE.search(h.body))
    if not has_priv:
        return False, True
    has_authz = bool(_AUTHZ_SCOPE_GUARD_RE.search(h.body))
    return True, has_authz


def ssrf_state(h: ToolHandler) -> tuple[bool, bool]:
    """Return ``(has_http_fetch_sink, enforces_ssrf_guard)``."""
    has_fetch = bool(_HTTP_FETCH_SINK_RE.search(h.body))
    if not has_fetch:
        return False, True
    has_guard = bool(_SSRF_GUARD_RE.search(h.body))
    return True, has_guard


def path_traversal_state(h: ToolHandler) -> tuple[bool, bool]:
    """Return ``(has_fs_path_sink, enforces_path_containment)``."""
    has_fs = bool(_FS_PATH_SINK_RE.search(h.body))
    if not has_fs:
        return False, True
    has_guard = bool(_PATH_CONTAINMENT_RE.search(h.body))
    return True, has_guard


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-mcp-agentic-rails-v2/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "mcp_tool_def": [],
        "has_poison_payload": [],
        "dynamic_untrusted_desc": [],
        "mcp_tool_handler": [],
        "reads_external_data": [],
        "enforces_2kib_spill_cap": [],
        "wraps_untrusted_envelope": [],
        "privileged_tool_sink": [],
        "enforces_authz_scope": [],
        "http_fetch_sink": [],
        "enforces_ssrf_guard": [],
        "fs_path_sink": [],
        "enforces_path_containment": [],
    }

    for sf in ctx.sources:
        if not MCP_MARKER_RE.search(sf.text):
            continue
        tid = f"{sf.path}:mcp_tool"
        facts["mcp_tool_def"].append([tid])
        for _tool, _ln, poison, dyn in mcp_tool_poisoning_hits(sf):
            if poison:
                facts["has_poison_payload"].append([tid])
            if dyn:
                facts["dynamic_untrusted_desc"].append([tid])

    for h in mcp_handlers_for(ctx):
        fid = h.fid
        facts["mcp_tool_handler"].append([fid])

        reads_ext, cap_ok, env_ok, _ = spill_and_injection_state(h)
        if reads_ext:
            facts["reads_external_data"].append([fid])
            if cap_ok:
                facts["enforces_2kib_spill_cap"].append([fid])
            if env_ok:
                facts["wraps_untrusted_envelope"].append([fid])

        priv, authz = confused_deputy_state(h)
        if priv:
            facts["privileged_tool_sink"].append([fid])
            if authz:
                facts["enforces_authz_scope"].append([fid])

        fetch, ssrf_ok = ssrf_state(h)
        if fetch:
            facts["http_fetch_sink"].append([fid])
            if ssrf_ok:
                facts["enforces_ssrf_guard"].append([fid])

        fs_sink, path_ok = path_traversal_state(h)
        if fs_sink:
            facts["fs_path_sink"].append([fid])
            if path_ok:
                facts["enforces_path_containment"].append([fid])

    return {k: v for k, v in facts.items() if v}
