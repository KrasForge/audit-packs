"""CLI registration for ``pack-interop-v1`` (``audit_packs.interop``)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
INTEROP_DIR = "interop"


def _cmd_interop_init(args: argparse.Namespace) -> None:
    from audit_packs.interop.artefacts import init_interop_output

    print(init_interop_output(args.output, force=args.force))


def _cmd_interop_fingerprint(args: argparse.Namespace) -> None:
    from audit_packs.interop.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    pack_out = (output_dir / INTEROP_DIR).resolve()
    pack_out.mkdir(parents=True, exist_ok=True)
    (pack_out / "fingerprint.json").write_text(json.dumps(fp, indent=2))
    if getattr(args, "skeleton", False):
        from audit_packs.skeleton import emit_pack_skeleton

        skel, sk_md = emit_pack_skeleton(program, pack_out, pack=INTEROP_DIR)
        print(json.dumps({**fp, "skeleton": {"path": str(sk_md), "totals": skel["totals"]}}, indent=2))
        return
    print(json.dumps(fp, indent=2))


def _cmd_interop_detect(args: argparse.Namespace) -> None:
    from audit_packs.interop.checks import run_findings
    from audit_packs.interop.detectors import DetectorContext
    from audit_packs.interop.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    sources = load_program(program)
    ctx = DetectorContext.from_sources(program, [(s.path, s.text) for s in sources])
    payload = run_findings(ctx)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INTEROP_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_interop_datalog(args: argparse.Namespace) -> None:
    from audit_packs.interop.integrations.logos import run_datalog_check

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_datalog_check(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INTEROP_DIR / "datalog-check.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result["document"], indent=2))
    print(json.dumps(result["document"], indent=2))


def _cmd_interop_threat_model(args: argparse.Namespace) -> None:
    from audit_packs.interop.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    payload = run_threat_model(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INTEROP_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_interop_exploit_gen(args: argparse.Namespace) -> None:
    from audit_packs.interop.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)
    out_path = (output_dir / INTEROP_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_interop_dynamic(args: argparse.Namespace) -> None:
    from audit_packs.interop.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    payload = run_dynamic(program, skip_tools=args.skip_tools)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INTEROP_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_interop_doctor(args: argparse.Namespace) -> None:
    from audit_packs.interop.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")


def _cmd_interop_taxonomy(args: argparse.Namespace) -> None:
    from audit_packs.interop.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:28} {c.default_severity:6} {c.title}")


def _cmd_interop_brief(_args: argparse.Namespace) -> None:
    from audit_packs.interop import load_brief

    print(load_brief())


def _cmd_interop_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init -> fingerprint -> threat-model -> detect ->
    datalog -> exploit-gen -> bridge (strictly as p4/p6 candidates)."""
    from audit_core.pack_bridge import route_findings
    from audit_packs.interop.artefacts import init_interop_output
    from audit_packs.interop.checks import run_findings
    from audit_packs.interop.detectors import DetectorContext
    from audit_packs.interop.exploit import run_exploit_gen
    from audit_packs.interop.fingerprint import run_fingerprint
    from audit_packs.interop.integrations.logos import export_datalog_check
    from audit_packs.interop.source import load_program
    from audit_packs.interop.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / INTEROP_DIR).resolve()
    written: list[str] = []
    errors: list[str] = []

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    try:
        init_interop_output(output_dir)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"init: {exc}")

    try:
        _write("fingerprint.json", run_fingerprint(program))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"fingerprint: {exc}")

    try:
        _write("threat-model.json", run_threat_model(program))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"threat-model: {exc}")

    findings_payload: dict = {}
    try:
        sources = load_program(program)
        ctx = DetectorContext.from_sources(program, [(s.path, s.text) for s in sources])
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
        ctx_dl = DetectorContext.from_sources(program, [(s.path, s.text) for s in sources])
        _write("datalog-check.json", export_datalog_check(ctx_dl))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"detect: {exc}")

    try:
        _write("exploit-prep.json", run_exploit_gen(program, output_dir=output_dir))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"exploit-gen: {exc}")

    try:
        route_findings(
            findings_payload, pack=INTEROP_DIR, output_dir=output_dir, program=program
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"bridge: {exc}")

    summary = {
        "pack": INTEROP_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": findings_payload.get("counts", {}),
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def register(sub: argparse._SubParsersAction) -> None:
    """Register ``pack-interop-v1`` CLI subcommands."""
    p_init = sub.add_parser("interop-init", help="Scaffold interop pack output templates")
    p_init.add_argument("output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR))
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_interop_init)

    p_fp = sub.add_parser("interop-fingerprint", help="Fingerprint cross-chain/L2 interop contracts")
    p_fp.add_argument("program", type=Path)
    p_fp.add_argument("--output-dir", type=Path, default=None)
    p_fp.add_argument("--skeleton", action="store_true", help="Also emit skeleton.md under interop/")
    p_fp.set_defaults(func=_cmd_interop_fingerprint)

    p_det = sub.add_parser("interop-detect", help="Run pack-interop-v1 static detectors")
    p_det.add_argument("program", type=Path)
    p_det.add_argument("--output-dir", type=Path, default=None)
    p_det.set_defaults(func=_cmd_interop_detect)

    p_dl = sub.add_parser("interop-datalog", help="Export logos.datalog-check-v1 interop rules & facts")
    p_dl.add_argument("program", type=Path)
    p_dl.add_argument("--output-dir", type=Path, default=None)
    p_dl.set_defaults(func=_cmd_interop_datalog)

    p_tm = sub.add_parser("interop-threat-model", help="Build pack-interop-v1 threat model")
    p_tm.add_argument("program", type=Path)
    p_tm.add_argument("--output-dir", type=Path, default=None)
    p_tm.set_defaults(func=_cmd_interop_threat_model)

    p_exp = sub.add_parser("interop-exploit-gen", help="Generate pack-interop-v1 PoC scaffolds")
    p_exp.add_argument("program", type=Path)
    p_exp.add_argument("--output-dir", type=Path, default=None)
    p_exp.set_defaults(func=_cmd_interop_exploit_gen)

    p_dyn = sub.add_parser("interop-dynamic", help="Run Foundry tests for pack-interop-v1")
    p_dyn.add_argument("program", type=Path)
    p_dyn.add_argument("--skip-tools", action="store_true")
    p_dyn.add_argument("--output-dir", type=Path, default=None)
    p_dyn.set_defaults(func=_cmd_interop_dynamic)

    p_doc = sub.add_parser("interop-doctor", help="Check external tool availability for pack-interop-v1")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_interop_doctor)

    p_tax = sub.add_parser("interop-taxonomy", help="List pack-interop-v1 vulnerability taxonomy")
    p_tax.add_argument("--json", action="store_true")
    p_tax.set_defaults(func=_cmd_interop_taxonomy)

    p_br = sub.add_parser("interop-brief", help="Print pack-interop-v1 specialist BRIEF.md")
    p_br.set_defaults(func=_cmd_interop_brief)

    p_run = sub.add_parser("interop-run", help="Run full pack-interop-v1 pipeline and route candidates")
    p_run.add_argument("program", type=Path)
    p_run.add_argument("--output-dir", type=Path, default=None)
    p_run.add_argument("--skip-tools", action="store_true", default=True)
    p_run.set_defaults(func=_cmd_interop_run)
