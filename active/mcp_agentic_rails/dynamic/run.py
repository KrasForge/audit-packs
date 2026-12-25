"""Run pytest or Foundry tests and ingest failures for ``pack-mcp-agentic-rails-v2``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import run, tool_envelope
from audit_packs.mcp_agentic_rails.findings import Finding

_DETECTOR = "mcp_agentic_rails.dynamic"
_FORGE_FAIL_RE = re.compile(r"^\[FAIL(?::\s*([^\]]+))?\]\s+([A-Za-z_]\w*)\(\)")
_PYTEST_FAIL_RE = re.compile(r"^FAILED\s+(\S+::\S+)(?:\s+-\s+(.*))?$")


def parse_violations(text: str) -> list[dict]:
    out: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip()
        m = _FORGE_FAIL_RE.match(stripped)
        if m:
            reason = (m.group(1) or "test failed").strip()
            test = m.group(2)
            out.append({"test": test, "message": f"{test}(): {reason}"})
            continue
        pm = _PYTEST_FAIL_RE.match(stripped)
        if pm:
            test = pm.group(1)
            reason = (pm.group(2) or "assertion failed").strip()
            out.append({"test": test, "message": f"{test}: {reason}"})
    return out


def run_dynamic(program_dir: Path, *, skip_tools: bool = False, timeout: int = 900) -> dict:
    program_dir = Path(program_dir).resolve()
    use_forge = (program_dir / "foundry.toml").is_file()
    binary = "forge" if use_forge else "pytest"
    argv = ["forge", "test", "-vv"] if use_forge else ["pytest", "-q"]
    result, should_run = tool_envelope(
        binary, binary, skip_tools=skip_tools,
        install_hint="https://getfoundry.sh" if use_forge else "pip install pytest",
    )
    result["findings"] = []
    if not should_run:
        return result
    proc = run(argv, cwd=program_dir, timeout=timeout)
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
