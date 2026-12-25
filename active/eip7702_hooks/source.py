"""Source loader and Solidity markers for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SolContract, SourceFile, load_files, parse_solidity

SUFFIXES: tuple[str, ...] = (".sol",)

EIP7702_MARKER_RE = re.compile(
    r"\b(?:tx\.origin|extcodesize|0xef0100|executeBatch|ERC7821|"
    r"Simple7702Account|DelegatedAccount|EIP7702)\b",
    re.IGNORECASE,
)
V4_HOOK_MARKER_RE = re.compile(
    r"\b(?:IHooks|BaseHook|IPoolManager|PoolKey|BeforeSwapDelta|"
    r"beforeSwap|afterSwap|beforeAddLiquidity|afterAddLiquidity|"
    r"beforeRemoveLiquidity|afterRemoveLiquidity|beforeInitialize|"
    r"afterInitialize|beforeDonate|afterDonate|unlockCallback)\b"
)
EIP1153_MARKER_RE = re.compile(r"\b(?:tstore|tload|transient)\b")


def load_program(program_dir: Path) -> list[SourceFile]:
    return load_files(program_dir, suffixes=SUFFIXES)


def parse_program(sources: list[SourceFile]) -> list[SolContract]:
    contracts: list[SolContract] = []
    for sf in sources:
        if sf.suffix == ".sol":
            contracts.extend(parse_solidity(sf.path, sf.text))
    return contracts
