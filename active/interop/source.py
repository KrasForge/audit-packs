"""Source loader and Solidity parser cache for ``pack-interop-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SolContract, SourceFile, load_files, parse_solidity

SUFFIXES: tuple[str, ...] = (".sol",)

LZ_MARKER_RE = re.compile(
    r"\b(?:OApp|OAppCore|OAppReceiver|IOAppComposer|ILayerZeroEndpointV2|"
    r"lzCompose|_lzReceive|sendCompose|_acceptNonce|nextNonce)\b"
)
WORMHOLE_MARKER_RE = re.compile(
    r"\b(?:IWormhole|ITokenBridge|IWormholeRelayer|INttManager|"
    r"transferTokens|transferTokensWithPayload|completeTransfer|"
    r"normalizeAmount|deNormalizeAmount|parseAndVerifyVM|receiveWormholeMessages)\b"
)
CCIP_MARKER_RE = re.compile(
    r"\b(?:CCIPReceiver|IAny2EVMMessageReceiver|IRouterClient|"
    r"ccipReceive|_ccipReceive|Any2EVMMessage|sourceChainSelector)\b"
)
ARBSYS_MARKER_RE = re.compile(
    r"\b(?:ArbSys|IArbSys|arbBlockNumber|sequencerUptimeFeed|Arbitrum\w*|ArbGasInfo)\b"
    r"|0x0{38}64\b|address\s*\(\s*(?:100|0x64)\s*\)",
    re.IGNORECASE,
)


def load_program(program_dir: Path) -> list[SourceFile]:
    """Load in-scope Solidity files under *program_dir*."""
    return load_files(program_dir, suffixes=SUFFIXES)


def parse_program(sources: list[SourceFile]) -> list[SolContract]:
    """Parse all Solidity contracts across *sources*."""
    contracts: list[SolContract] = []
    for sf in sources:
        if sf.suffix == ".sol":
            contracts.extend(parse_solidity(sf.path, sf.text))
    return contracts
