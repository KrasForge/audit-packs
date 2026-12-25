"""Shared Solidity AST/heuristic helpers and fact extraction for ``pack-interop-v1``."""

from __future__ import annotations

import re

from audit_packs.interop.detectors import DetectorContext
from audit_packs.interop.source import (
    ARBSYS_MARKER_RE,
    CCIP_MARKER_RE,
    LZ_MARKER_RE,
    WORMHOLE_MARKER_RE,
    parse_program,
)

from audit_packs.sol_scan import SolContract, SolFunction

# LayerZero V2 lzCompose checks
_LZ_ENDPOINT_MOD_RE = re.compile(r"\bonlyEndpoint\b|\bonlyLzEndpoint\b", re.IGNORECASE)
_LZ_ENDPOINT_BODY_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)\s*(?:address\s*\(\s*)?\w*endpoint\w*\s*\)?"
    r"|(?:address\s*\(\s*)?\w*endpoint\w*\s*\)?\s*(?:==|!=)\s*msg\.sender",
    re.IGNORECASE,
)
_LZ_FROM_MOD_RE = re.compile(
    r"\bonly(?:Trusted)?(?:OApp|Composer|Peer|Sender)\b", re.IGNORECASE
)

# LayerZero V2 ordered queue checks
_LZ_ORDERED_CONTRACT_RE = re.compile(
    r"\b(?:OAppOrdered|_acceptNonce|inboundNonce|orderedNonce|receivedNonce)\b"
)
_LZ_NEXT_NONCE_NONZERO_RE = re.compile(
    r"\bfunction\s+nextNonce\b[^{]*\{[^}]*(?:inboundNonce|receivedNonce|lastNonce|nonce\s*\+\s*1)",
    re.DOTALL,
)
_EXT_CALL_RE = re.compile(
    r"\.\s*(?:transfer|transferFrom|safeTransfer|safeTransferFrom|safeMint|"
    r"mint|burn|swap|deposit|withdraw|onReceive|execute|call|staticcall)\s*(?:\{|\()"
)
_NONBLOCKING_RE = re.compile(
    r"\btry\b|\bcatch\b|\bfailedMessages\b|\bstoreFailed\b|\bpendingClaims\b|"
    r"\bclaimable\b|\bnonblocking\b",
    re.IGNORECASE,
)

# Wormhole decimal dust checks
_WORMHOLE_TRANSFER_CALL_RE = re.compile(
    r"\.\s*(?:transferTokens|transferTokensWithPayload|wrapAndTransferETH|"
    r"sendTokenWithPayloadToEvm|transfer\s*\(\s*\w+\s*,\s*\w*chain)\s*\("
)
_WORMHOLE_DUST_NORM_RE = re.compile(
    r"\b(?:normalizeAmount|deNormalizeAmount|removeDust|trim|untrim|"
    r"trimmedAmount|dustRemoved|cleanAmount|normalizedAmount)\b"
    r"|10\s*\*\*\s*\(\s*\w*decimals\w*\s*-\s*8\s*\)",
    re.IGNORECASE,
)
_BALANCE_DELTA_RE = re.compile(
    r"balanceBefore[\s\S]{0,400}balanceAfter|balBefore[\s\S]{0,400}balAfter",
)
_DECIMALS_CAP_RE = re.compile(r"decimals\w*\s*(?:<=|<)\s*8")
_HARDCODED_1E10_RE = re.compile(r"(?:1e10|10\s*\*\*\s*10)\b")

# Chainlink CCIP checks
_CCIP_ROUTER_MOD_RE = re.compile(r"\bonlyRouter\b", re.IGNORECASE)
_CCIP_ROUTER_BODY_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)\s*(?:address\s*\(\s*)?(?:i_router|router|ccipRouter|getRouter\s*\(\s*\))\s*\)?"
    r"|(?:address\s*\(\s*)?(?:i_router|router|ccipRouter|getRouter\s*\(\s*\))\s*\)?\s*(?:==|!=)\s*msg\.sender",
    re.IGNORECASE,
)
_CCIP_SOURCE_CHAIN_MOD_RE = re.compile(
    r"\bonlyAllowlisted(?:Chain|Source|SourceChain)?\b|\bonlyAllowedChain\b|\bonlyTrustedSource\b",
    re.IGNORECASE,
)
_CCIP_SOURCE_CHAIN_BODY_RE = re.compile(
    r"\bsourceChainSelector\b",
)
_CCIP_SENDER_MOD_RE = re.compile(
    r"\bonlyAllowlisted(?:Sender|Source)?\b|\bonlyAllowedSender\b|\bonlyTrustedSender\b|\bonlyTrustedSource\b",
    re.IGNORECASE,
)
_CCIP_SENDER_BODY_RE = re.compile(
    r"abi\.decode\s*\([^)]*\.sender\b[^)]*\)[\s\S]{0,250}(?:require|if\s*\(|revert|allowlisted|trusted|peers|senders|==|!=)"
    r"|(?:allowlisted|trusted|peers|senders)\w*\s*\[[^\]]*sender[^\]]*\]"
    r"|\b_?validate(?:Source|Sender)\b",
    re.IGNORECASE,
)

# Arbitrum ArbSys & Sequencer Uptime checks
_BLOCK_NUMBER_RE = re.compile(r"\bblock\.number\b")
_ARBSYS_BLOCK_RE = re.compile(r"\barbBlockNumber\s*\(\s*\)")
_ORACLE_READ_RE = re.compile(r"\blatestRoundData\s*\(\s*\)|\blatestAnswer\s*\(\s*\)")
_SEQUENCER_CHECK_RE = re.compile(
    r"\b(?:sequencerUptimeFeed|sequencerFeed|l2Sequencer|isSequencerUp|"
    r"_checkSequencer|checkSequencer|GRACE_PERIOD)\b",
    re.IGNORECASE,
)


def contracts_for(ctx: DetectorContext) -> list[SolContract]:
    cached = ctx._parse_cache.get("contracts")
    if cached is None:
        cached = parse_program(ctx.sources)
        ctx._parse_cache["contracts"] = cached
    return cached


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def lz_compose_checks(fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(has_endpoint_check, has_from_check)`` for an ``lzCompose`` fn."""
    has_endpoint = bool(
        _LZ_ENDPOINT_MOD_RE.search(fn.header)
        or _LZ_ENDPOINT_BODY_RE.search(fn.body)
    )
    param_names = fn.param_names()
    from_param = param_names[0] if param_names else "_from"
    from_re = re.compile(
        rf"\b{re.escape(from_param)}\b\s*(?:==|!=)"
        rf"|(?:==|!=)\s*\b{re.escape(from_param)}\b"
        rf"|\b(?:trusted|allowed|peers|oapps|composers)\w*\s*\[\s*{re.escape(from_param)}\s*\]",
        re.IGNORECASE,
    )
    has_from = bool(_LZ_FROM_MOD_RE.search(fn.header) or from_re.search(fn.body))
    return has_endpoint, has_from


def is_lz_ordered_contract(contract: SolContract) -> bool:
    """True when *contract* implements ordered LayerZero V2 message delivery."""
    if _LZ_ORDERED_CONTRACT_RE.search(contract.body):
        return True
    if any("Ordered" in base for base in contract.bases):
        return True
    return bool(_LZ_NEXT_NONCE_NONZERO_RE.search(contract.body))


def lz_ordered_receive_state(contract: SolContract, fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(has_external_call, has_nonblocking_catch)``."""
    return bool(_EXT_CALL_RE.search(fn.body)), bool(_NONBLOCKING_RE.search(fn.body))


def wormhole_dust_state(contract: SolContract, fn: SolFunction) -> tuple[bool, bool]:
    """Return ``(is_wormhole_bridge_fn, normalizes_dust)``."""
    if not WORMHOLE_MARKER_RE.search(contract.body) and not WORMHOLE_MARKER_RE.search(fn.body):
        return False, True
    if not _WORMHOLE_TRANSFER_CALL_RE.search(fn.body):
        return False, True
    # Check whether dust normalization happens properly (and not via hardcoded 1e10).
    has_norm = bool(
        _WORMHOLE_DUST_NORM_RE.search(fn.body)
        or _BALANCE_DELTA_RE.search(fn.body)
        or _DECIMALS_CAP_RE.search(fn.body)
    )
    if _HARDCODED_1E10_RE.search(fn.body) and not _DECIMALS_CAP_RE.search(fn.body):
        has_norm = False
    return True, has_norm


def ccip_receive_checks(contract: SolContract, fn: SolFunction) -> tuple[bool, bool, bool]:
    """Return ``(checks_router, checks_source_chain, checks_sender)``."""
    inherits_ccip_receiver = any("CCIPReceiver" in b for b in contract.bases)
    if fn.name == "_ccipReceive" and inherits_ccip_receiver:
        has_router = True
    else:
        has_router = bool(
            _CCIP_ROUTER_MOD_RE.search(fn.header)
            or _CCIP_ROUTER_BODY_RE.search(fn.body)
        )
    has_source_chain = bool(
        _CCIP_SOURCE_CHAIN_MOD_RE.search(fn.header)
        or _CCIP_SOURCE_CHAIN_BODY_RE.search(fn.body)
    )
    has_sender = bool(
        _CCIP_SENDER_MOD_RE.search(fn.header)
        or _CCIP_SENDER_BODY_RE.search(fn.body)
    )
    return has_router, has_source_chain, has_sender


def is_arbsys_l2_contract(contract: SolContract) -> bool:
    return bool(
        ARBSYS_MARKER_RE.search(contract.body)
        or ARBSYS_MARKER_RE.search(contract.name)
        or any(ARBSYS_MARKER_RE.search(b) for b in contract.bases)
    )


def arbsys_fn_state(contract: SolContract, fn: SolFunction) -> tuple[bool, bool, bool, bool]:
    """Return ``(uses_l1_block, uses_arbsys_block, reads_oracle, checks_sequencer)``."""
    uses_l1_block = bool(_BLOCK_NUMBER_RE.search(fn.body))
    uses_arbsys_block = bool(_ARBSYS_BLOCK_RE.search(fn.body))
    reads_oracle = bool(_ORACLE_READ_RE.search(fn.body))
    checks_sequencer = bool(
        _SEQUENCER_CHECK_RE.search(fn.body)
        or _SEQUENCER_CHECK_RE.search(fn.header)
    )
    return uses_l1_block, uses_arbsys_block, reads_oracle, checks_sequencer


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-interop-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "lz_compose_fn": [],
        "checks_lz_endpoint": [],
        "checks_lz_compose_from": [],
        "lz_ordered_receive": [],
        "external_call_in": [],
        "has_nonblocking_catch": [],
        "wormhole_bridge_fn": [],
        "normalizes_dust": [],
        "ccip_receive_fn": [],
        "checks_ccip_router": [],
        "checks_ccip_source_chain": [],
        "checks_ccip_sender": [],
        "arbsys_l2_fn": [],
        "uses_l1_block_number": [],
        "uses_arbsys_block": [],
        "reads_oracle": [],
        "checks_sequencer_uptime": [],
    }
    for contract in contracts_for(ctx):
        if contract.kind == "interface":
            continue
        ordered = is_lz_ordered_contract(contract)
        is_arb = is_arbsys_l2_contract(contract)
        for fn in contract.functions:
            if fn.kind != "function":
                continue
            fid = f"{fn.file}:{fn.qualified}"

            if fn.name == "lzCompose":
                facts["lz_compose_fn"].append([fid])
                has_ep, has_from = lz_compose_checks(fn)
                if has_ep:
                    facts["checks_lz_endpoint"].append([fid])
                if has_from:
                    facts["checks_lz_compose_from"].append([fid])

            if fn.name == "_lzReceive" and ordered:
                facts["lz_ordered_receive"].append([fid])
                has_ext, has_nb = lz_ordered_receive_state(contract, fn)
                if has_ext:
                    facts["external_call_in"].append([fid])
                if has_nb:
                    facts["has_nonblocking_catch"].append([fid])

            is_wh, norm = wormhole_dust_state(contract, fn)
            if is_wh:
                facts["wormhole_bridge_fn"].append([fid])
                if norm:
                    facts["normalizes_dust"].append([fid])

            if fn.name in ("ccipReceive", "_ccipReceive") and (
                CCIP_MARKER_RE.search(contract.body)
                or CCIP_MARKER_RE.search(fn.params)
                or any("CCIP" in b for b in contract.bases)
            ):
                facts["ccip_receive_fn"].append([fid])
                has_r, has_sc, has_s = ccip_receive_checks(contract, fn)
                if has_r:
                    facts["checks_ccip_router"].append([fid])
                if has_sc:
                    facts["checks_ccip_source_chain"].append([fid])
                if has_s:
                    facts["checks_ccip_sender"].append([fid])

            if is_arb:
                l1_blk, arb_blk, oracle, seq = arbsys_fn_state(contract, fn)
                if l1_blk or arb_blk or oracle:
                    facts["arbsys_l2_fn"].append([fid])
                if l1_blk:
                    facts["uses_l1_block_number"].append([fid])
                if arb_blk:
                    facts["uses_arbsys_block"].append([fid])
                if oracle:
                    facts["reads_oracle"].append([fid])
                if seq:
                    facts["checks_sequencer_uptime"].append([fid])

    return {k: v for k, v in facts.items() if v}


__all__ = [
    "ARBSYS_MARKER_RE",
    "CCIP_MARKER_RE",
    "LZ_MARKER_RE",
    "WORMHOLE_MARKER_RE",
    "arbsys_fn_state",
    "ccip_receive_checks",
    "clear_cache",
    "contracts_for",
    "extract_datalog_facts",
    "is_arbsys_l2_contract",
    "is_lz_ordered_contract",
    "lz_compose_checks",
    "lz_ordered_receive_state",
    "wormhole_dust_state",
]
