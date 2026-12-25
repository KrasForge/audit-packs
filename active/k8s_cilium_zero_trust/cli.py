"""CLI registration for ``pack-k8s-cilium-zero-trust-v1`` (``audit_packs.k8s_cilium_zero_trust``)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
PACK_DIR = "k8s_cilium_zero_trust"


def _cmd_init(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.artefacts import init_k8s_cilium_zero_trust_output

    print(init_k8s_cilium_zero_trust_output(args.output, force=args.force))


def _cmd_fingerprint(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    pack_out = (output_dir / PACK_DIR).resolve()
    pack_out.mkdir(parents=True, exist_ok=True)
    (pack_out / "fingerprint.json").write_text(json.dumps(fp, indent=2))
    if getattr(args, "skeleton", False):
        from audit_packs.skeleton import emit_pack_skeleton

        skel, sk_md = emit_pack_skeleton(program, pack_out, pack=PACK_DIR)
        print(json.dumps({**fp, "skeleton": {"path": str(sk_md), "totals": skel["totals"]}}, indent=2))
        return
    print(json.dumps(fp, indent=2))


def _cmd_detect(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.checks import run_findings
    from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext
    from audit_packs.k8s_cilium_zero_trust.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    sources = load_program(program)
    ctx = DetectorContext.from_sources(program, [(s.path, s.text) for s in sources])
    payload = run_findings(ctx)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / PACK_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_datalog(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.integrations.logos import run_datalog_check

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_datalog_check(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / PACK_DIR / "datalog-check.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result["document"], indent=2))
    print(json.dumps(result["document"], indent=2))


def _cmd_threat_model(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    payload = run_threat_model(program)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / PACK_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_exploit_gen(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)
    out_path = (output_dir / PACK_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_dynamic(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    payload = run_dynamic(program, skip_tools=args.skip_tools)
    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / PACK_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_doctor(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")


def _cmd_taxonomy(args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:32} {c.default_severity:6} {c.title}")


def _cmd_brief(_args: argparse.Namespace) -> None:
    from audit_packs.k8s_cilium_zero_trust import load_brief

    print(load_brief())


def _cmd_run(args: argparse.Namespace) -> None:
    """One-command pipeline routing static hits strictly as p4/p6 candidates."""
    from audit_core.pack_bridge import route_findings
    from audit_packs.k8s_cilium_zero_trust.artefacts import init_k8s_cilium_zero_trust_output
    from audit_packs.k8s_cilium_zero_trust.checks import run_findings
    from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext
    from audit_packs.k8s_cilium_zero_trust.exploit import run_exploit_gen
    from audit_packs.k8s_cilium_zero_trust.fingerprint import run_fingerprint
    from audit_packs.k8s_cilium_zero_trust.integrations.logos import export_datalog_check
    from audit_packs.k8s_cilium_zero_trust.source import load_program
    from audit_packs.k8s_cilium_zero_trust.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / PACK_DIR).resolve()
    written: list[str] = []
    errors: list[str] = []

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    try:
        init_k8s_cilium_zero_trust_output(output_dir)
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
            findings_payload, pack=PACK_DIR, output_dir=output_dir, program=program
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"bridge: {exc}")

    summary = {
        "pack": PACK_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": findings_payload.get("counts", {}),
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def register(sub: argparse._SubParsersAction) -> None:
    """Register ``pack-k8s-cilium-zero-trust-v1`` CLI subcommands."""
    p_init = sub.add_parser("k8s-cilium-zero-trust-init", help="Scaffold k8s_cilium_zero_trust output templates")
    p_init.add_argument("output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR))
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_fp = sub.add_parser("k8s-cilium-zero-trust-fingerprint", help="Fingerprint K8s/Cilium zero-trust targets")
    p_fp.add_argument("program", type=Path)
    p_fp.add_argument("--output-dir", type=Path, default=None)
    p_fp.add_argument("--skeleton", action="store_true", help="Also emit skeleton.md under k8s_cilium_zero_trust/")
    p_fp.set_defaults(func=_cmd_fingerprint)

    p_det = sub.add_parser("k8s-cilium-zero-trust-detect", help="Run pack-k8s-cilium-zero-trust-v1 static detectors")
    p_det.add_argument("program", type=Path)
    p_det.add_argument("--output-dir", type=Path, default=None)
    p_det.set_defaults(func=_cmd_detect)

    p_dl = sub.add_parser("k8s-cilium-zero-trust-datalog", help="Export logos.datalog-check-v1 rules & facts")
    p_dl.add_argument("program", type=Path)
    p_dl.add_argument("--output-dir", type=Path, default=None)
    p_dl.set_defaults(func=_cmd_datalog)

    p_tm = sub.add_parser("k8s-cilium-zero-trust-threat-model", help="Build pack-k8s-cilium-zero-trust-v1 threat model")
    p_tm.add_argument("program", type=Path)
    p_tm.add_argument("--output-dir", type=Path, default=None)
    p_tm.set_defaults(func=_cmd_threat_model)

    p_exp = sub.add_parser("k8s-cilium-zero-trust-exploit-gen", help="Generate pack-k8s-cilium-zero-trust-v1 PoC scaffolds")
    p_exp.add_argument("program", type=Path)
    p_exp.add_argument("--output-dir", type=Path, default=None)
    p_exp.set_defaults(func=_cmd_exploit_gen)

    p_dyn = sub.add_parser("k8s-cilium-zero-trust-dynamic", help="Run pytest policy tests for pack-k8s-cilium-zero-trust-v1")
    p_dyn.add_argument("program", type=Path)
    p_dyn.add_argument("--skip-tools", action="store_true")
    p_dyn.add_argument("--output-dir", type=Path, default=None)
    p_dyn.set_defaults(func=_cmd_dynamic)

    p_doc = sub.add_parser("k8s-cilium-zero-trust-doctor", help="Check external tool availability")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_tax = sub.add_parser("k8s-cilium-zero-trust-taxonomy", help="List pack-k8s-cilium-zero-trust-v1 taxonomy")
    p_tax.add_argument("--json", action="store_true")
    p_tax.set_defaults(func=_cmd_taxonomy)

    p_br = sub.add_parser("k8s-cilium-zero-trust-brief", help="Print pack-k8s-cilium-zero-trust-v1 specialist BRIEF.md")
    p_br.set_defaults(func=_cmd_brief)

    p_run = sub.add_parser("k8s-cilium-zero-trust-run", help="Run full pack-k8s-cilium-zero-trust-v1 pipeline")
    p_run.add_argument("program", type=Path)
    p_run.add_argument("--output-dir", type=Path, default=None)
    p_run.add_argument("--skip-tools", action="store_true", default=True)
    p_run.set_defaults(func=_cmd_run)
