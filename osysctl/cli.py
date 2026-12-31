

from __future__ import annotations
from .recognise import known_only
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .html_report import report_to_html
from .ui import _strip_ansi
import io
import contextlib
from . import ui
from .deps import Any, Dict, List, Optional, Path, argparse, json, sys
from .audit import audit
from .config import BASELINES, CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .export import EXPORTERS, report_to_csv, report_to_json, report_to_md, report_to_sarif, report_to_txt
from .finding_model import SEVERITIES, sev_at_least, sev_label
from .grading import _GRADE_ORDER
from .listing import explain_key, list_rules_text
from .parser import parse_sysctl_dump
from .remediation import build_remediation
from .render import render_drift, render_grade, render_report, render_rule_matrix, top_actions
from .rules import RULES
from .snapshots import diff_snapshot, load_snapshot, render_diff, save_snapshot
from .ui import C, color, section

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSysctl --scan                              audit /etc/sysctl.conf + sysctl.d
  OSysctl --scan --live                       include live /proc/sys + drift
  OSysctl --scan --baseline kspp -g           strict KSPP grade only
  OSysctl --root /mnt/image --scan            offline collected tree
  OSysctl --conf ./99-tuning.conf             audit a single file
  OSysctl --scan --snapshot sysctl-a.txt      live state from `sysctl -a` dump
  OSysctl --scan --live --diff                live-vs-persistent drift table
  OSysctl --scan --save-snapshot              save snapshot to ~/OSysctl/snapshots
  OSysctl --scan --diff base.json --fail-on-regression
  OSysctl --scan --fix -o 60-owl-hardening.conf
  OSysctl --scan --format sarif -o osysctl.sarif --fail-on high
  OSysctl --explain kernel.kptr_restrict
  OSysctl --list-rules --baseline stig
  OSysctl --scan -o report.html --accept accepted.json
  OSysctl --compare old.json new.json     two saved JSON reports
  OSysctl --demo                              self-test (exit 3 on missed detection)

exit codes: 0 ok · 1 error · 2 --fail-on / --min-grade gate · 3 regression or demo miss
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _fmt(report: Dict[str, Any], fmt: str, min_sev: str, show_pass: bool) -> str:
    if fmt == "txt":
        return report_to_txt(report, min_sev, show_pass)
    if fmt == "md":
        return report_to_md(report, min_sev, show_pass)
    if fmt == "csv":
        return report_to_csv(report, min_sev, show_pass)
    if fmt == "html":
        return report_to_html(report, min_sev)
    if fmt == "sarif":
        return report_to_sarif(report, "low" if min_sev in ("info", "pass") else min_sev)
    return report_to_json(report)

def _guess_format(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    ext = Path(path).suffix.lower().lstrip(".")
    return {"txt": "txt", "md": "md", "markdown": "md", "json": "json", "csv": "csv",
            "sarif": "sarif", "html": "html"}.get(ext)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSysctl", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OSysctl — offline Linux kernel sysctl hardening auditor (read-only)")
    src = parser.add_argument_group("sources")
    src.add_argument("--scan", action="store_true",
                     help="scan system sysctl.conf + sysctl.d (under --root if given)")
    src.add_argument("--root", metavar="DIR", help="treat DIR as filesystem root (collected tree)")
    src.add_argument("--conf", metavar="FILE", action="append", default=[],
                     help="extra sysctl file applied last (repeatable; alone = single-file audit)")
    src.add_argument("--live", action="store_true", help="read live values from (ROOT)/proc/sys")
    src.add_argument("--snapshot", metavar="FILE", help="live values from a `sysctl -a` dump")
    pol = parser.add_argument_group("policy")
    pol.add_argument("--baseline", choices=list(BASELINES), help="expected baseline (default from config)")
    pol.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this")
    pol.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                     help="exit 2 if any failing finding is >= SEV")
    pol.add_argument("--min-grade", metavar="G", help="exit 2 if grade is below G")
    pol.add_argument("--no-perms", action="store_true", help="skip config file permission checks")
    out = parser.add_argument_group("output")
    out.add_argument("-g", "--grade", action="store_true", help="grade + subscores only")
    out.add_argument("--matrix", action="store_true", help="per-rule matrix")
    out.add_argument("--fix", action="store_true", help="print remediation drop-in")
    out.add_argument("--diff", nargs="?", const="", metavar="SNAPSHOT",
                     help="no arg: live-vs-persistent drift; with FILE: diff against snapshot")
    out.add_argument("--fail-on-regression", action="store_true", help="exit 3 if --diff regresses")
    out.add_argument("--save-snapshot", nargs="?", const="", metavar="FILE",
                     help="save snapshot (default ~/OSysctl/snapshots)")
    out.add_argument("--format", choices=list(EXPORTERS), help="report format (txt|md|json|csv|sarif|html)")
    out.add_argument("--json", action="store_true", help="same as --format json")
    out.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    out.add_argument("--show-pass", action="store_true", help="include passing checks")
    out.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    out.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    out.add_argument("-q", "--quiet", action="store_true", help="terse console output")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    misc = parser.add_argument_group("misc")
    misc.add_argument("--list-rules", action="store_true", help="list the rule catalogue")
    misc.add_argument("--explain", metavar="KEY", help="explain a key or rule ID")
    misc.add_argument("--demo", action="store_true", help="run built-in self-test")
    misc.add_argument("--version", action="version",
                      version=f"OSysctl {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
    baseline = args.baseline or CONFIG.get("baseline", "cis")
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    show_pass = args.show_pass or bool(CONFIG.get("show_pass", False))

    fmt = "json" if args.json else (args.format or _guess_format(args.output) or "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or "none", _emit)
    if args.demo:
        if not args.output:
            return run_demo(quiet=False)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(quiet=False)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.list_rules:
        if args.json:
            return _emit(json.dumps(RULES, indent=2), args.output)
        return _emit(list_rules_text(args.baseline), args.output)
    if args.explain:
        return 0 if explain_key(args.explain) else 1

    if not (args.scan or args.root or args.conf or args.live or args.snapshot):
        parser.print_help()
        return 0

    root = "/"
    if args.root:
        rp = Path(args.root).expanduser()
        if not rp.is_dir():
            print(f"[ERROR] --root {args.root} is not a directory", file=sys.stderr)
            return 1
        root = str(rp.resolve())
    for c_ in args.conf:
        if not Path(c_).expanduser().is_file():
            print(f"[ERROR] --conf {c_}: file not found", file=sys.stderr)
            return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List = []
    args.conf = known_only(args.conf, skipped)
    for p, why in skipped:
        print(f"[ERROR] not graded: {p} ({why})", file=sys.stderr)
    if skipped and not (args.conf or args.scan or args.root or args.live or args.snapshot):
        return 1
    scan_system = bool(args.scan or args.root or not args.conf)
    live_override = None
    if args.snapshot:
        try:
            live_override = parse_sysctl_dump(Path(args.snapshot).expanduser().read_text(
                encoding="utf-8", errors="replace"))
        except OSError as e:
            print(f"[ERROR] cannot read {args.snapshot}: {e}", file=sys.stderr)
            return 1
        if not live_override:
            print("[ERROR] no key = value lines in snapshot", file=sys.stderr)
            return 1
    use_live = bool(args.live or (args.diff == "" and live_override is None))
    if use_live and not (Path(root) / "proc" / "sys").is_dir() and root == "/":
        print("[!] /proc/sys not available — live state skipped", file=sys.stderr)

    rep = audit(root=root, confs=args.conf, scan_system=scan_system, use_live=use_live,
                baseline=baseline, live_override=live_override,
                check_perms=not args.no_perms and bool(CONFIG.get("check_perms", True)))

    if scan_system and not any(f["entries"] for f in rep["files"]) and not rep["live"]["available"] and not any(
            (Path(root) / d).is_dir() for d in ("etc", "usr", "run")):
        print(f"[ERROR] not graded: no Linux file system under {root}", file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    rep["min_severity"] = min_sev
    rc = 1 if skipped else 0
    if args.save_snapshot is not None:
        p = save_snapshot(rep, args.save_snapshot or None)
        if p:
            print(f"[+] snapshot saved: {p}", file=sys.stderr)
        else:
            rc = 1

    if args.diff is not None:
        if args.diff == "":
            if fmt == "json":
                _emit(json.dumps({"drift": rep["drift"], "runtime_only": [
                    f for f in rep["findings"] if f["id"] == "OSC-DRF-002"]}, indent=2), args.output)
            else:
                render_drift(rep)
            return 3 if (args.fail_on_regression and rep["drift"]) else rc
        base = load_snapshot(args.diff)
        if not base:
            return 1
        d = diff_snapshot(base, rep)
        if fmt == "json":
            _emit(json.dumps(d, indent=2, default=str), args.output)
        else:
            render_diff(d)
        if args.fail_on_regression and d["regression"]:
            return 3
        return rc

    if args.fix:
        rc = _emit(build_remediation(rep), args.output) or rc
    elif args.output or fmt != "txt":
        rc = _emit(_fmt(rep, fmt, min_sev, show_pass), args.output) or rc
    elif args.grade:
        render_grade(rep)
        top = top_actions(rep, 5)
        if top:
            section("Top Priority Fixes")
            for i, x in enumerate(top, 1):
                print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")
                if x["fix"]:
                    print(f"  │      {color(x['fix'], C.GREEN)}")
    elif args.matrix:
        render_rule_matrix(rep)
        render_grade(rep)
    else:
        render_report(rep, min_sev, show_pass, verbose=not args.quiet)

    if args.fail_on:
        bad = [f for f in rep["findings"] if f["status"] == "fail" and sev_at_least(f["severity"], args.fail_on)]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    if args.min_grade:
        want = args.min_grade.upper()
        if want not in _GRADE_ORDER:
            print(f"[ERROR] unknown grade {args.min_grade}", file=sys.stderr)
            return 1
        if _GRADE_ORDER.index(rep["grade"]["grade"]) < _GRADE_ORDER.index(want):
            print(f"[FAIL] grade {rep['grade']['grade']} below required {want}", file=sys.stderr)
            rc = 2
    return rc
