"""Shared Solidity parsing and Datalog fact extraction for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

import re

from audit_packs.eip7702_hooks.detectors import DetectorContext
from audit_packs.eip7702_hooks.source import parse_program

from audit_packs.sol_scan import SolContract, SolFunction

# 1. tx.origin == msg.sender EOA assumption
_TX_ORIGIN_EOA_RE = re.compile(
    r"\btx\.origin\s*(?:==|!=)\s*msg\.sender\b"
    r"|\bmsg\.sender\s*(?:==|!=)\s*tx\.origin\b"
)

# 2. extcodesize / code.length EOA assumption
_EXTCODESIZE_EOA_RE = re.compile(
    r"\bextcodesize\s*\([^)]*\)"
    r"|\.code\.length\s*(?:==|!=|>|>=)\s*0\b"
    r"|\bisContract\s*\("
)
_EIP7702_PREFIX_RE = re.compile(r"0xef0100\b", re.IGNORECASE)

# 3. Delegated EOA re-init & signature replay / sweeper
_WALLET_MARKER_RE = re.compile(
    r"\b(?:7702|ERC7821|Delegat\w*|SmartAccount|SmartWallet|executeBatch|"
    r"sweep\w*|setImplementation|BatchExecutor)\b",
    re.IGNORECASE,
)
_INIT_FN_NAMES = frozenset({"initialize", "init", "setup", "initializeAccount"})
_SELF_CALL_MOD_RE = re.compile(r"\bonlySelf\b|\bonlyThis\b|\bonlyEntryPointOrSelf\b", re.IGNORECASE)
_SELF_CALL_BODY_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)\s*address\s*\(\s*this\s*\)"
    r"|address\s*\(\s*this\s*\)\s*(?:==|!=)\s*msg\.sender"
    r"|\b_checkSelf\s*\(\s*\)",
)
_SIG_VERIFY_RE = re.compile(
    r"\b(?:ecrecover|ECDSA\.recover|ECDSA\.tryRecover|SignatureChecker\.isValidSignatureNow)\s*\("
)
_NONCE_BIND_RE = re.compile(
    r"\b(?:nonce|nonces|usedNonces|nonceBitmap)\b[\s\S]{0,200}(?:\+\+|=\s*true|\|=\s*|used|consume)",
    re.IGNORECASE,
)
_NONCE_SIMPLE_RE = re.compile(
    r"(?:usedNonces|nonces|nonceBitmap)\s*\[[^\]]+\]\s*(?:=|\+\+)"
    r"|\bnonces?\s*\+\+|\+\+\s*\bnonces?\b|\b_useNonce\s*\(",
    re.IGNORECASE,
)
_CHAIN_DOMAIN_RE = re.compile(
    r"\b(?:block\.chainid|DOMAIN_SEPARATOR|_domainSeparatorV4|_hashTypedDataV4|"
    r"domainSeparator|EIP712)\b"
)

# 4. Uniswap v4 hook callback auth
V4_CALLBACK_NAMES: frozenset[str] = frozenset({
    "beforeInitialize",
    "afterInitialize",
    "beforeAddLiquidity",
    "afterAddLiquidity",
    "beforeRemoveLiquidity",
    "afterRemoveLiquidity",
    "beforeSwap",
    "afterSwap",
    "beforeDonate",
    "afterDonate",
    "unlockCallback",
})
_PM_MOD_RE = re.compile(
    r"\bonly(?:By)?PoolManager\b|\bonlyManager\b", re.IGNORECASE
)
_PM_BODY_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)\s*(?:address\s*\(\s*)?(?:poolManager|manager|i_poolManager|POOL_MANAGER)\s*\)?"
    r"|(?:address\s*\(\s*)?(?:poolManager|manager|i_poolManager|POOL_MANAGER)\s*\)?\s*(?:==|!=)\s*msg\.sender"
    r"|\b_verifyPoolManager\s*\(\s*\)",
    re.IGNORECASE,
)

# 5. EIP-1153 transient storage (tstore/tload + Solidity `transient` state vars)
_TSTORE_CALL_RE = re.compile(r"\btstore\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)")
_TRANSIENT_DECL_RE = re.compile(
    r"\b(?:uint\d*|int\d*|bool|address|bytes\d*)\s+"
    r"(?:(?:public|private|internal)\s+)?transient\s+"
    r"(?:(?:public|private|internal)\s+)?([A-Za-z_]\w*)\b"
    r"|\btransient\s+(?:uint\d*|int\d*|bool|address|bytes\d*)\s+([A-Za-z_]\w*)\b"
)


def contracts_for(ctx: DetectorContext) -> list[SolContract]:
    cached = ctx._parse_cache.get("contracts")
    if cached is None:
        cached = parse_program(ctx.sources)
        ctx._parse_cache["contracts"] = cached
    return cached


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def uses_tx_origin_eoa(fn: SolFunction) -> bool:
    return bool(_TX_ORIGIN_EOA_RE.search(fn.body))


def extcodesize_state(fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(uses_extcodesize_eoa, checks_eip7702_prefix)``."""
    return (
        bool(_EXTCODESIZE_EOA_RE.search(fn.body)),
        bool(_EIP7702_PREFIX_RE.search(fn.body)),
    )


def is_delegated_wallet_contract(contract: SolContract) -> bool:
    return bool(
        _WALLET_MARKER_RE.search(contract.name)
        or _WALLET_MARKER_RE.search(contract.body)
        or any(_WALLET_MARKER_RE.search(b) for b in contract.bases)
    )


def delegated_init_state(contract: SolContract, fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(is_delegated_init, checks_self_caller)``."""
    if fn.kind != "function" or fn.name not in _INIT_FN_NAMES or not fn.is_external_or_public:
        return False, True
    if not is_delegated_wallet_contract(contract):
        return False, True
    has_self = bool(
        _SELF_CALL_MOD_RE.search(fn.header)
        or _SELF_CALL_BODY_RE.search(fn.body)
    )
    return True, has_self


def delegated_sig_exec_state(fn: SolFunction) -> tuple[bool, bool, bool]:
    """Return ``(is_sig_exec, binds_nonce, binds_chain_domain)``."""
    if fn.kind != "function" or not _SIG_VERIFY_RE.search(fn.body):
        return False, True, True
    has_nonce = bool(
        _NONCE_SIMPLE_RE.search(fn.body) or _NONCE_BIND_RE.search(fn.body)
    )
    has_domain = bool(_CHAIN_DOMAIN_RE.search(fn.body))
    return True, has_nonce, has_domain


def v4_hook_auth_state(fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(is_external_v4_callback, checks_pool_manager)``."""
    if fn.kind != "function" or fn.name not in V4_CALLBACK_NAMES:
        return False, True
    if not fn.is_external_or_public:
        return False, True
    has_pm = bool(_PM_MOD_RE.search(fn.header) or _PM_BODY_RE.search(fn.body))
    return True, has_pm


def transient_vars_in(contract: SolContract) -> set[str]:
    names: set[str] = set()
    for m in _TRANSIENT_DECL_RE.finditer(contract.body):
        var = m.group(1) or m.group(2)
        if var:
            names.add(var)
    return names


def _is_zero_expr(expr: str) -> bool:
    cleaned = expr.strip()
    return cleaned in {"0", "0x0", "false", "address(0)", "bytes32(0)"}


def tstore_slots_in(
    contract: SolContract, fn: SolFunction
) -> tuple[set[str], set[str]]:
    """Return ``(written_nonzero_slots, cleared_slots)`` for *fn*."""
    written: set[str] = set()
    cleared: set[str] = set()

    for m in _TSTORE_CALL_RE.finditer(fn.body):
        slot = re.sub(r"\s+", "", m.group(1))
        val = m.group(2).strip()
        if _is_zero_expr(val):
            cleared.add(slot)
        else:
            written.add(slot)

    for var in transient_vars_in(contract):
        if re.search(rf"\bdelete\s+{re.escape(var)}\b", fn.body):
            cleared.add(var)
        for assign in re.finditer(
            rf"\b{re.escape(var)}\s*=\s*([^;]+);", fn.body
        ):
            rhs = assign.group(1).strip()
            if _is_zero_expr(rhs):
                cleared.add(var)
            else:
                written.add(var)

    return written, cleared


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-eip7702-hooks-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "uses_tx_origin_eoa": [],
        "uses_extcodesize_eoa": [],
        "checks_eip7702_prefix": [],
        "delegated_init_fn": [],
        "checks_self_caller": [],
        "delegated_sig_exec": [],
        "binds_nonce": [],
        "binds_chain_domain": [],
        "v4_hook_callback": [],
        "checks_pool_manager": [],
        "tstore_write": [],
        "tstore_clear": [],
    }
    for contract in contracts_for(ctx):
        if contract.kind == "interface":
            continue
        for fn in contract.functions:
            if fn.kind not in ("function", "modifier"):
                continue
            fid = f"{fn.file}:{fn.qualified}"

            if uses_tx_origin_eoa(fn):
                facts["uses_tx_origin_eoa"].append([fid])

            uses_ecs, has_prefix = extcodesize_state(fn)
            if uses_ecs:
                facts["uses_extcodesize_eoa"].append([fid])
            if has_prefix:
                facts["checks_eip7702_prefix"].append([fid])

            is_init, has_self = delegated_init_state(contract, fn)
            if is_init:
                facts["delegated_init_fn"].append([fid])
                if has_self:
                    facts["checks_self_caller"].append([fid])

            is_sig, has_nonce, has_domain = delegated_sig_exec_state(fn)
            if is_sig:
                facts["delegated_sig_exec"].append([fid])
                if has_nonce:
                    facts["binds_nonce"].append([fid])
                if has_domain:
                    facts["binds_chain_domain"].append([fid])

            is_hook, has_pm = v4_hook_auth_state(fn)
            if is_hook:
                facts["v4_hook_callback"].append([fid])
                if has_pm:
                    facts["checks_pool_manager"].append([fid])

            written, cleared = tstore_slots_in(contract, fn)
            for slot in sorted(written):
                facts["tstore_write"].append([fid, f"{contract.name}.{slot}"])
            for slot in sorted(cleared):
                facts["tstore_clear"].append([fid, f"{contract.name}.{slot}"])

    return {k: v for k, v in facts.items() if v}
