"""Run Foundry tests and ingest failures for ``pack-eip7702-hooks-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import run, tool_envelope
from audit_packs.eip7702_hooks.findings import Finding

_DETECTOR = "eip7702_hooks.dynamic"
_FAIL_RE = re.compile(r"^\[FAIL(?::\s*([^\]]+))?\]\s+([A-Za-z_]\w*)\(\)")


def parse_violations(text: str) -> list[dict]:
    out: list[dict] = []
    for line in text.splitlines():
        m = _FAIL_RE.match(line.strip())
        if m:
            reason = (m.group(1) or "test failed").strip()
            test = m.group(2)
            out.append({"test": test, "message": f"{test}(): {reason}"})
    return out


def run_dynamic(program_dir: Path, *, skip_tools: bool = False, timeout: int = 900) -> dict:
    program_dir = Path(program_dir).resolve()
    result, should_run = tool_envelope(
        "forge", "forge", skip_tools=skip_tools, install_hint="https://getfoundry.sh"
    )
    result["findings"] = []
    if not should_run:
        return result
    proc = run(["forge", "test", "-vv"], cwd=program_dir, timeout=timeout)
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    violations = parse_violations(combined)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not violations
    result["findings"] = [
        Finding(
            detector=_DETECTOR,
            category="dynamic-violation",
            severity="high",
            confidence=0.85,
            message=v["message"],
            context=v["test"],
        ).to_dict()
        for v in violations
    ]
    return result
