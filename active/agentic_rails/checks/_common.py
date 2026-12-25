"""Shared parsers and Datalog fact extraction for ``pack-agentic-rails-v1``."""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_packs.agentic_rails.detectors import DetectorContext
from audit_packs.agentic_rails.source import (
    ERC8004_MARKER_RE,
    MCP_MARKER_RE,
    X402_MARKER_RE,
    parse_solidity_program,
)

from audit_packs.sol_scan import (
    SolContract,
    SolFunction,
    SourceFile,
    blank_c_like,
    blank_python_comments,
    line_of,
    match_brace,
)

# ── 1. ERC-8004 agent registry URI / domain proof ────────────────────────────
_ERC8004_REGISTER_NAMES = frozenset({
    "register", "registerAgent", "newAgent", "mintAgent",
})
_ERC8004_UPDATE_NAMES = frozenset({
    "setAgentURI", "updateAgentURI", "setTokenURI", "setAgentDomain",
    "updateAgent", "setAgentCard", "setMetadataURI",
})
_AGENT_OWNER_MOD_RE = re.compile(
    r"\bonlyAgentOwner\b|\bonlyOwnerOf\b|\bonlyApprovedOrOwner\b", re.IGNORECASE
)
_AGENT_OWNER_BODY_RE = re.compile(
    r"\b(?:ownerOf|_ownerOf|_isAuthorized|isApprovedOrOwner|_checkAuthorized|"
    r"agentOwner|agents\s*\[[^\]]+\]\.owner)\b"
)
_DOMAIN_PROOF_RE = re.compile(
    r"\b(?:domainProof|verifyDomainProof|verifyDomain|metadataHash|contentHash|"
    r"cardHash|uriHash|wellKnownHash|dnsProof|attestation|ECDSA\.recover|"
    r"SignatureChecker|verifyProof|ecrecover)\b",
    re.IGNORECASE,
)

# ── 2. x402 payment settlement replay / deadline / TOCTOU / allowance ────────
_X402_FN_NAME_RE = re.compile(
    r"(?:settle|verify|pay|payment|x402|charge|facilitat|middleware|gate|unlock)",
    re.IGNORECASE,
)
_NONCE_CONSUME_RE = re.compile(
    r"(?:usedNonces|spentNonces|usedPayments|consumedNonces|settledPayments|"
    r"processedNonces|seenNonces|nonceStore|idempotency)\s*(?:\[|\.add\s*\(|\.set\s*\(|\.has\s*\()"
    r"|\btransferWithAuthorization\b"
    r"|\b_useNonce\s*\(|\bmarkNonceUsed\s*\(|\bconsumeNonce\s*\(",
    re.IGNORECASE,
)
_DEADLINE_RE = re.compile(
    r"\b(?:validBefore|deadline|expiresAt|expiry|expiration|validUntil)\b",
    re.IGNORECASE,
)
_UNLIMITED_ALLOWANCE_RE = re.compile(
    r"type\s*\(\s*uint256\s*\)\s*\.max\b"
    r"|\bMaxUint256\b|\bMAX_UINT256\b"
    r"|0x[fF]{64}\b"
)
_SETTLE_CALL_RE = re.compile(
    r"\b(?:settlePayment|settle|transferWithAuthorization|transferFrom|safeTransferFrom)\s*\(",
    re.IGNORECASE,
)
_VERIFY_ONLY_RE = re.compile(r"\bverifyPayment\s*\(|\bfacilitator\.verify\s*\(", re.IGNORECASE)
_SERVE_BEFORE_SETTLE_RE = re.compile(
    r"\b(?:next\s*\(\s*\)|res\.(?:json|send)\s*\(|return\s+(?:response|data|result|payload))"
    r"[\s\S]{0,300}\b(?:settlePayment|facilitator\.settle)\s*\(",
    re.IGNORECASE,
)

# ── 3. MCP tool poisoning ────────────────────────────────────────────────────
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

# ── 4. MCP unbounded output ──────────────────────────────────────────────────
_UNBOUNDED_READ_RE = re.compile(
    r"\.read_text\s*\(\s*\)"
    r"|\.read_bytes\s*\(\s*\)"
    r"|\.read\s*\(\s*\)"
    r"|\breadFileSync\s*\("
    r"|\bfs\.promises\.readFile\s*\(|\breadFile\s*\("
    r"|\bfetch\s*\("
    r"|\brequests\.(?:get|post)\s*\("
    r"|\bhttpx\.(?:get|post|AsyncClient)\b"
    r"|\bsubprocess\.(?:run|check_output)\s*\("
    r"|\b(?:execSync|spawnSync)\s*\("
    r"|\bSELECT\s+\*\b"
    r"|\.fetchall\s*\(\s*\)"
    r"|\.rglob\s*\("
    r"|\breaddirSync\s*\(",
    re.IGNORECASE,
)
_OUTPUT_CAP_RE = re.compile(
    r"\b(?:max_bytes|maxBytes|MAX_OUTPUT|MAX_BYTES|MAX_CHARS|MAX_LEN|"
    r"max_chars|max_size|maxSize|truncate|spill|spill_to_file|head_bytes|"
    r"byte_limit|output_limit)\b"
    r"|\.slice\s*\(\s*0\s*,"
    r"|\[\s*:\s*(?:[A-Z_][A-Z0-9_]*|\d+)\s*\]"
    r"|\bLIMIT\s+\d+\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CodeHandler:
    """A parsed function/handler from Solidity, TS/JS, or Python."""

    name: str
    file: str
    line: int
    body: str
    raw_body: str
    lang: str  # "sol" | "js" | "py"


def solidity_contracts_for(ctx: DetectorContext) -> list[SolContract]:
    cached = ctx._parse_cache.get("sol_contracts")
    if cached is None:
        cached = parse_solidity_program(ctx.sources)
        ctx._parse_cache["sol_contracts"] = cached
    return cached


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


# ── ERC-8004 helpers ─────────────────────────────────────────────────────────

def is_erc8004_contract(contract: SolContract) -> bool:
    return bool(
        ERC8004_MARKER_RE.search(contract.name)
        or ERC8004_MARKER_RE.search(contract.body)
        or any(ERC8004_MARKER_RE.search(b) for b in contract.bases)
    )


def erc8004_uri_fn_state(
    contract: SolContract, fn: SolFunction
) -> tuple[bool, bool, bool, bool]:
    """Return ``(is_uri_mutator, is_updater, checks_owner, checks_domain_proof)``."""
    if fn.kind != "function" or not fn.is_external_or_public:
        return False, False, True, True
    if not is_erc8004_contract(contract):
        return False, False, True, True
    is_reg = fn.name in _ERC8004_REGISTER_NAMES
    is_upd = fn.name in _ERC8004_UPDATE_NAMES
    if not (is_reg or is_upd):
        return False, False, True, True
    has_owner = bool(
        _AGENT_OWNER_MOD_RE.search(fn.header)
        or _AGENT_OWNER_BODY_RE.search(fn.body)
    )
    has_proof = bool(_DOMAIN_PROOF_RE.search(fn.body) or _DOMAIN_PROOF_RE.search(fn.params))
    return True, is_upd, has_owner, has_proof


# ── Multi-lang handler extraction (TS/JS & Python) ───────────────────────────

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


def _extract_js_handlers(sf: SourceFile) -> list[CodeHandler]:
    code = blank_c_like(sf.text, blank_strings=False)
    handlers: list[CodeHandler] = []
    pos = 0
    for m in _JS_FN_RE.finditer(code):
        if m.start() < pos:
            continue
        open_idx = m.end() - 1
        close_idx = match_brace(code, open_idx)
        pos = close_idx
        name = m.group(1) or m.group(2) or m.group(3) or "handler"
        body_blanked = blank_c_like(sf.text[open_idx + 1:close_idx - 1], blank_strings=True)
        handlers.append(CodeHandler(
            name=name,
            file=sf.path,
            line=line_of(sf.text, m.start()),
            body=body_blanked,
            raw_body=sf.text[open_idx + 1:close_idx - 1],
            lang="js",
        ))
    return handlers


def _extract_py_handlers(sf: SourceFile) -> list[CodeHandler]:
    lines = sf.text.splitlines(keepends=True)
    offsets: list[int] = []
    acc = 0
    for ln in lines:
        offsets.append(acc)
        acc += len(ln)

    handlers: list[CodeHandler] = []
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
        raw_chunk = sf.text[m.start():end_idx]
        # Include decorator lines directly above the def so `@mcp.tool` is visible.
        deco_start = start_line_idx
        while deco_start > 0 and lines[deco_start - 1].lstrip().startswith("@"):
            deco_start -= 1
        full_raw = sf.text[offsets[deco_start]:end_idx]
        body_clean = blank_python_comments(raw_chunk, blank_strings=False)
        handlers.append(CodeHandler(
            name=m.group("name"),
            file=sf.path,
            line=start_line_idx + 1,
            body=body_clean,
            raw_body=full_raw,
            lang="py",
        ))
    return handlers


def x402_handlers_for(ctx: DetectorContext) -> list[CodeHandler]:
    """Collect Solidity, TS/JS, and Python functions implementing x402 settlement."""
    out: list[CodeHandler] = []
    for contract in solidity_contracts_for(ctx):
        if contract.kind == "interface":
            continue
        c_is_x402 = bool(X402_MARKER_RE.search(contract.name) or X402_MARKER_RE.search(contract.body))
        for fn in contract.functions:
            if fn.kind != "function" or not fn.is_external_or_public:
                continue
            if c_is_x402 and _X402_FN_NAME_RE.search(fn.name):
                out.append(CodeHandler(
                    name=fn.qualified,
                    file=fn.file,
                    line=fn.line,
                    body=fn.body,
                    raw_body=fn.raw_body,
                    lang="sol",
                ))
    for sf in ctx.sources:
        if not X402_MARKER_RE.search(sf.text):
            continue
        if sf.suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            for h in _extract_js_handlers(sf):
                if _X402_FN_NAME_RE.search(h.name) or X402_MARKER_RE.search(h.raw_body):
                    out.append(h)
        elif sf.suffix == ".py":
            for h in _extract_py_handlers(sf):
                if _X402_FN_NAME_RE.search(h.name) or X402_MARKER_RE.search(h.raw_body):
                    out.append(h)
    return out


def x402_handler_state(h: CodeHandler) -> tuple[bool, bool, bool, bool]:
    """Return ``(consumes_nonce, has_deadline, settles_before_serve, unlimited_allowance)``."""
    text = h.raw_body if h.lang != "sol" else h.body
    consumes_nonce = bool(_NONCE_CONSUME_RE.search(text))
    has_deadline = bool(_DEADLINE_RE.search(text))
    unlimited = bool(_UNLIMITED_ALLOWANCE_RE.search(text))
    has_settle = bool(_SETTLE_CALL_RE.search(text))
    verify_only = bool(_VERIFY_ONLY_RE.search(text)) and not has_settle
    serve_before = bool(_SERVE_BEFORE_SETTLE_RE.search(text))
    settles_before_serve = (not verify_only) and (not serve_before)
    return consumes_nonce, has_deadline, settles_before_serve, unlimited


# ── MCP tool poisoning & unbounded output helpers ────────────────────────────

def mcp_tool_poisoning_hits(sf: SourceFile) -> list[tuple[str, int, bool, bool]]:
    """Return list of ``(tool_id, line, has_poison_payload, has_dynamic_desc)``."""
    if not MCP_MARKER_RE.search(sf.text):
        return []
    hits: list[tuple[str, int, bool, bool]] = []
    poison_match = _POISON_PHRASE_RE.search(sf.text) or _INVISIBLE_UNICODE_RE.search(sf.text)
    dyn_match = _DYNAMIC_DESC_RE.search(sf.text)
    if poison_match or dyn_match:
        anchor = poison_match or dyn_match
        assert anchor is not None
        ln = line_of(sf.text, anchor.start())
        hits.append((
            f"{sf.path}:mcp_tool",
            ln,
            bool(poison_match),
            bool(dyn_match),
        ))
    return hits


def mcp_handlers_for(ctx: DetectorContext) -> list[CodeHandler]:
    """Collect MCP tool handler functions across Python and TS/JS sources."""
    out: list[CodeHandler] = []
    for sf in ctx.sources:
        if not MCP_MARKER_RE.search(sf.text):
            continue
        if sf.suffix == ".py":
            for h in _extract_py_handlers(sf):
                if re.search(r"@\s*\w*mcp\w*\.tool\b|\bcall_tool\b", h.raw_body):
                    out.append(h)
        elif sf.suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            for h in _extract_js_handlers(sf):
                out.append(h)
    return out


def mcp_handler_output_state(h: CodeHandler) -> tuple[bool, bool]:
    """Return ``(reads_unbounded_source, caps_output_size)``."""
    text = h.raw_body
    reads_unbounded = bool(_UNBOUNDED_READ_RE.search(text))
    caps_output = bool(_OUTPUT_CAP_RE.search(text))
    return reads_unbounded, caps_output


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-agentic-rails-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "erc8004_uri_mutator": [],
        "erc8004_uri_updater": [],
        "checks_agent_owner": [],
        "checks_domain_proof": [],
        "x402_settlement_fn": [],
        "consumes_payment_nonce": [],
        "enforces_payment_deadline": [],
        "settles_before_serve": [],
        "uses_unlimited_allowance": [],
        "mcp_tool_def": [],
        "has_poison_payload": [],
        "dynamic_untrusted_desc": [],
        "mcp_tool_handler": [],
        "reads_unbounded_source": [],
        "caps_output_size": [],
    }

    for contract in solidity_contracts_for(ctx):
        if contract.kind == "interface":
            continue
        for fn in contract.functions:
            is_mut, is_upd, has_owner, has_proof = erc8004_uri_fn_state(contract, fn)
            if not is_mut:
                continue
            fid = f"{fn.file}:{fn.qualified}"
            facts["erc8004_uri_mutator"].append([fid])
            if is_upd:
                facts["erc8004_uri_updater"].append([fid])
            if has_owner:
                facts["checks_agent_owner"].append([fid])
            if has_proof:
                facts["checks_domain_proof"].append([fid])

    for h in x402_handlers_for(ctx):
        fid = f"{h.file}:{h.name}"
        facts["x402_settlement_fn"].append([fid])
        nonce, deadline, settles, unlimited = x402_handler_state(h)
        if nonce:
            facts["consumes_payment_nonce"].append([fid])
        if deadline:
            facts["enforces_payment_deadline"].append([fid])
        if settles:
            facts["settles_before_serve"].append([fid])
        if unlimited:
            facts["uses_unlimited_allowance"].append([fid])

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
        fid = f"{h.file}:{h.name}"
        facts["mcp_tool_handler"].append([fid])
        unbounded, capped = mcp_handler_output_state(h)
        if unbounded:
            facts["reads_unbounded_source"].append([fid])
        if capped:
            facts["caps_output_size"].append([fid])

    return {k: v for k, v in facts.items() if v}
