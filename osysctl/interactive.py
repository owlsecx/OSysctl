

from __future__ import annotations
from .recognise import why_unknown
from .compare import DIFF_FORMATS, compare_reports, read_report, render_comparison
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, Optional, Path, json, re
from .audit import audit
from .config import BASELINES, CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _SNAP_DIR, save_config
from .constants import __author__, __license__, __version__, __website__
from .demo import run_demo
from .finding_model import CATEGORIES, SEVERITIES, sev_label
from .listing import explain_key, render_rules
from .parser import parse_sysctl_dump
from .remediation import build_remediation, fix_commands
from .render import render_drift, render_files, render_grade, render_overrides, render_report, render_rule_matrix, top_actions
from .rules import RULES, rules_for
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .snapshots import diff_snapshot, load_snapshot, render_diff, save_snapshot
from .spinner import spinner
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _run_audit(**kw: Any) -> Dict[str, Any]:
    return _without_accepted(spinner(audit, "Auditing sysctl configuration (read-only) ...", **kw))

def _need_last() -> Optional[Dict[str, Any]]:
    rep = _LAST["report"]
    if rep is None:
        warn("No audit in this session yet — running a system audit first.")
        rep = _run_audit(root="/", use_live=bool(CONFIG.get("use_live", True)))
        _remember(rep)
    return rep

def _ask_dir(prompt: str, default: str = "") -> Optional[str]:
    raw = ask(prompt, default).strip().strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if not p.is_dir():
        err("Not a directory: " + str(p)); return None
    return str(p)

def module_system() -> None:
    print_header("Full System Audit — /etc/sysctl.conf + sysctl.d")
    use_live = confirm("Include live /proc/sys snapshot?", bool(CONFIG.get("use_live", True)))
    rep = _run_audit(root="/", use_live=use_live)
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass", False)))
    offer_export(rep)

def module_root() -> None:
    print_header("Audit Collected Root Tree (--root)")
    hint("Point at a mounted image, container rootfs, or a tar-extracted triage collection.")
    root = _ask_dir("Root directory")
    if not root:
        return
    has_proc = (Path(root) / "proc" / "sys").is_dir()
    use_live = False
    if has_proc:
        use_live = confirm("A proc/sys tree was found — use it as live state?", True)
    rep = _run_audit(root=root, use_live=use_live)
    _remember(rep)
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass", False)))
    offer_export(rep, _safe_name(Path(root).name))

def module_file() -> None:
    print_header("Audit a Single sysctl File")
    raw = ask("Path to .conf file").strip().strip("'\"")
    if not raw:
        err("No path entered."); return
    p = Path(raw).expanduser()
    if not p.is_file():
        err("File not found: " + str(p)); return
    why = why_unknown(p)
    if why:
        err("Not graded: " + why); return
    rep = _run_audit(root="/", confs=[str(p)], scan_system=False, use_live=False)
    _remember(rep)
    info("Unset keys are evaluated at typical kernel defaults.")
    render_report(rep, CONFIG.get("min_severity", "info"), bool(CONFIG.get("show_pass", False)))
    offer_export(rep, _safe_name(p.name))

def module_drift() -> None:
    print_header("Live vs Persistent Drift")
    src = ask("Live source: [1] this host /proc/sys  [2] sysctl -a dump file", "1")
    if src == "2":
        raw = ask("Path to dump").strip().strip("'\"")
        try:
            dump = parse_sysctl_dump(Path(raw).expanduser().read_text(encoding="utf-8", errors="replace"))
        except OSError as e:
            err(str(e)); return
        if not dump:
            err("No key = value lines recognised."); return
        rep = _run_audit(root="/", live_override=dump)
    else:
        rep = _run_audit(root="/", use_live=True)
    _remember(rep)
    render_drift(rep)
    offer_export(rep, "drift")

def module_grade() -> None:
    print_header("Quick Grade")
    rep = _run_audit(root="/", use_live=bool(CONFIG.get("use_live", True)))
    _remember(rep)
    render_grade(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")

def module_matrix() -> None:
    print_header("Rule Matrix")
    rep = _need_last()
    if rep:
        render_rule_matrix(rep, only_fail=confirm("Show failing rules only?", False))

def module_rules() -> None:
    print_header("Rule Catalogue")
    b = ask("Filter by baseline (cis/stig/kspp/all)", "all").lower()
    render_rules(b if b in BASELINES else "all")
    print()
    info(str(len(RULES)) + " rules total.")

def module_explain() -> None:
    print_header("Explain a Key / Rule")
    q = ask("sysctl key or rule ID (e.g. kernel.kptr_restrict, OSC-NET-014)")
    if q:
        explain_key(q)

def module_remediation() -> None:
    print_header("Remediation Drop-in Generator")
    rep = _need_last()
    if not rep:
        return
    text = build_remediation(rep)
    print()
    for ln in text.splitlines():
        clr = C.DIM if ln.startswith("#") else C.GREEN
        print("  " + color(ln, clr))
    cmds = fix_commands(rep)
    if cmds:
        section("Runtime equivalents (apply now, not persistent)")
        for c_ in cmds:
            print("  │ " + color(c_, C.CYAN))
    offer_save(text, CONFIG.get("remediation_file", "60-owl-hardening.conf"))
    offer_clipboard(text)

def module_overrides() -> None:
    print_header("Duplicates & Override Map")
    rep = _need_last()
    if rep:
        render_files(rep)
        render_overrides(rep)

def module_snapshot() -> None:
    print_header("Snapshot / Diff")
    ch = menu_choice({"1": "Save snapshot of current audit", "2": "Diff current state against a snapshot",
                      "3": "List saved snapshots"})
    if ch == "1":
        rep = _need_last()
        if rep:
            p = save_snapshot(rep)
            if p:
                ok("Snapshot saved → " + str(p))
    elif ch == "2":
        snaps = sorted(_SNAP_DIR.glob("*.json")) if _SNAP_DIR.is_dir() else []
        default = str(snaps[-1]) if snaps else ""
        path = ask("Snapshot file", default)
        base = load_snapshot(path) if path else None
        if not base:
            return
        rep = _run_audit(root=base.get("root", "/"), use_live=bool(CONFIG.get("use_live", True)),
                         baseline=base.get("baseline"))
        _remember(rep)
        render_diff(diff_snapshot(base, rep))
    elif ch == "3":
        snaps = sorted(_SNAP_DIR.glob("*.json")) if _SNAP_DIR.is_dir() else []
        if not snaps:
            info("No snapshots in " + str(_SNAP_DIR))
        for s in snaps:
            try:
                d = json.loads(s.read_text(encoding="utf-8"))
                print(f"  │ {color(s.name, C.CYAN)}  grade {d.get('grade', '?')}  {d.get('taken', '')}")
            except (OSError, ValueError):
                print(f"  │ {color(s.name, C.RED)}  (unreadable)")

def module_demo() -> None:
    run_demo()

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSysctl; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_comparison(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osysctl-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<18} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)} Reset to defaults")
        print(f"  {color('[B]', C.RED)} Back")
        print()
        ch = input(color("  [»] Edit which setting: ", C.CYAN)).strip().upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            if save_config(CONFIG):
                ok("Settings reset.")
            continue
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice."); continue
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        elif k == "baseline":
            v = ask("Baseline (" + "/".join(BASELINES) + ")", cur).lower()
            if v not in BASELINES:
                err("Unknown baseline."); continue
            CONFIG[k] = v
        elif k == "min_severity":
            v = ask("Minimum severity (" + "/".join(SEVERITIES[:-1]) + ")", cur).lower()
            if v not in SEVERITIES[:-1]:
                err("Unknown severity."); continue
            CONFIG[k] = v
        elif isinstance(cur, int):
            v = ask(k, str(cur))
            try:
                n = int(v)
                if n < 1 or n > 1_000_000:
                    raise ValueError
                CONFIG[k] = n
            except ValueError:
                err("Enter a positive integer."); continue
        else:
            v = ask(k, str(cur))
            if k == "remediation_file" and not re.fullmatch(r"[A-Za-z0-9._-]+\.conf", v):
                err("Must be a plain *.conf file name."); continue
            CONFIG[k] = v
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}  (saved to {_CONFIG_FILE})")

def module_about() -> None:
    print_header("About OSysctl")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}  (" + ", ".join(b.upper() + " " + str(len(rules_for(b)))
                                          for b in ("cis", "stig", "kspp")) + ")")
    print()
    section("Grading model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * w, C.CYAN)} {w}")
    print()
    hint("A critical failure caps the grade at D; ≥3 high failures cap it at C.")
    hint("Load order emulates systemd-sysctl: /etc > /run > /usr/local/lib > /usr/lib > /lib.")
    hint("OSysctl never writes to /proc/sys or any config — strictly read-only.")
