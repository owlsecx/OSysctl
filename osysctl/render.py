

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List, Optional, textwrap
from .config import BASELINES
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_at_least, sev_label
from .grading import audit_fingerprint, grade_color
from .ui import C, color, info, ok, print_header, section, table, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100.0))
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 60 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def filter_findings(findings: List[Dict[str, str]], min_sev: str = "info",
                    show_pass: bool = False, categories: Optional[List[str]] = None) -> List[Dict[str, str]]:
    out = []
    for f in findings:
        if categories and f["category"] not in categories:
            continue
        if f["status"] == "pass":
            if show_pass:
                out.append(f)
            continue
        if sev_at_least(f["severity"], min_sev):
            out.append(f)
    return out

def render_summary(report: Dict[str, Any]) -> None:
    section("Scope")
    print(f"  │ Root       : {color(report['root'], C.CYAN)}")
    print(f"  │ Baseline   : {color(report['baseline'].upper(), C.MAGENTA)} — {BASELINES[report['baseline']]}")
    lv = report["live"]
    lv_s = color("yes (" + str(lv["count"]) + " keys from " + lv["base"] + ")", C.GREEN) if lv["available"] \
        else color("no (persistent config + kernel defaults)", C.DIM)
    print(f"  │ Live state : {lv_s}")
    print(f"  │ Files      : {len(report['files'])} applied, {len(report['masked'])} masked, "
          f"{len(report['shadowed'])} shadowed")
    print(f"  │ Keys set   : {len(report['effective'])}   Fingerprint: {audit_fingerprint(report)}")

def render_files(report: Dict[str, Any]) -> None:
    section("Load Order (as applied by systemd-sysctl / sysctl --system)")
    if not report["files"]:
        print("  │ " + color("no configuration files", C.DIM))
        return
    rows = []
    for i, f in enumerate(report["files"], 1):
        m = f.get("meta") or {}
        mode = m.get("mode", "?")
        if m.get("world_writable"):
            mode = color(mode, C.RED + C.BOLD)
        rows.append([str(i), f["path"], str(f["entries"]),
                     color(str(f["issues"]), C.ORANGE) if f["issues"] else "0", mode,
                     color(f["error"], C.RED) if f["error"] else ""])
    table(["#", "File", "Keys", "Bad", "Mode", "Error"], rows, max_col=60)
    for s in report["shadowed"]:
        print("  " + color("  shadowed: " + s["path"] + "  ← " + s["by"], C.DIM))
    for mk in report["masked"]:
        print("  " + color("  masked:   " + mk["path"], C.DIM))

def render_findings(report: Dict[str, Any], min_sev: str = "info", show_pass: bool = False,
                    categories: Optional[List[str]] = None, verbose: bool = True) -> None:
    ff = filter_findings(report["findings"], min_sev, show_pass, categories)
    section("Findings (" + str(len(ff)) + ")")
    if not ff:
        ok("No findings at or above '" + min_sev + "'.")
        return
    for f in ff:
        tag = color("PASS    ", C.GREEN) if f["status"] == "pass" else sev_label(f["severity"])
        print(f"  │ {tag} {color(f['id'], C.DIM)} {color(f['title'], C.WHITE)}")
        if f["key"]:
            exp = f["expected"] or "—"
            obs = f["observed"] or "—"
            print(f"  │          {color(f['key'], C.CYAN)}  expected {color(exp, C.GREEN)}  "
                  f"observed {color(obs, C.RED if f['status'] == 'fail' else C.WHITE)}")
        elif f["observed"]:
            print(f"  │          {color(f['observed'][:100], C.ORANGE)}")
        if f["source"]:
            print(f"  │          {color('at ' + f['source'], C.DIM)}")
        if verbose and f["status"] == "fail":
            if f["detail"]:
                width = max(40, min(terminal_width(), 100) - 14)
                for ln in textwrap.wrap(f["detail"], width=width):
                    print("  │          " + color(ln, C.DIM))
            if f["fix"]:
                print(f"  │          {color('fix:', C.BLUE)} {color(f['fix'], C.GREEN)}")
            refs = " ".join(x for x in (f["cwe"], ("MITRE " + f["mitre"]) if f["mitre"] else "") if x)
            if refs:
                print(f"  │          {color(refs, C.MAGENTA)}")

def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    section("Grade")
    big = color(f"  {g['grade']:^4}", grade_color(g["grade"]) + C.BOLD)
    print(f"  │ {big}  score {color(str(g['score']), C.WHITE)}/100   "
          f"failed checks: {color(str(g['fail_total']), C.RED if g['fail_total'] else C.GREEN)}")
    for cap in g["caps"]:
        print("  │ " + color("cap: " + cap, C.ORANGE))
    print("  │")
    for cat, (name, w) in CATEGORIES.items():
        s = report["subscores"].get(cat, 0)
        print(f"  │ {name:<26} {score_bar(s)} {s:3d}")
    cnt = g["counts"]
    print("  │")
    print("  │ " + "  ".join(color(s + ":" + str(cnt.get(s, 0)), _SEV_COLOR[s]) for s in SEVERITIES))

def render_rule_matrix(report: Dict[str, Any], only_fail: bool = False) -> None:
    section("Rule Matrix — " + report["baseline"].upper())
    rows = []
    for r in report["rules"]:
        if r["status"] == "n/a":
            continue
        if only_fail and r["status"] != "fail":
            continue
        st = {"pass": color("PASS", C.GREEN), "fail": color("FAIL", C.RED + C.BOLD),
              "absent": color("ABSENT", C.DIM)}.get(r["status"], r["status"])
        rows.append([r["id"], r["key"], r["expected"],
                     "—" if r["persistent"] is None else r["persistent"],
                     "—" if r["live"] is None else r["live"],
                     r["origin"], st])
    if rows:
        table(["ID", "Key", "Expect", "Persist", "Live", "Origin", "Status"], rows, max_col=44)
    else:
        ok("Nothing to show.")

def render_drift(report: Dict[str, Any]) -> None:
    section("Live vs Persistent Drift")
    if not report["live"]["available"]:
        warn("No live state — use --live (or --root with a collected proc/sys tree, or --snapshot).")
        return
    if not report["drift"]:
        ok("Running kernel matches persistent configuration for every configured key.")
    else:
        rows = [[d["key"], d["persistent"], color(d["live"], C.ORANGE), d["source"]]
                for d in report["drift"]]
        table(["Key", "Persistent", "Live", "Defined at"], rows, max_col=50)
    rt = [f for f in report["findings"] if f["id"] == "OSC-DRF-002"]
    if rt:
        print()
        warn(str(len(rt)) + " control(s) hardened at runtime only (lost on reboot):")
        for f in rt:
            print("  │   " + color(f["key"], C.CYAN) + "  " + color(f["observed"], C.DIM))

def render_overrides(report: Dict[str, Any]) -> None:
    section("Duplicates & Overrides Across Drop-ins")
    ov = report["overrides"]
    if not ov:
        ok("Every key is defined exactly once.")
    for o in ov:
        tag = color("WEAKENS", C.RED + C.BOLD) if o["weakening"] else \
            (color("CONFLICT", C.ORANGE) if o["kind"] == "conflict" else color("DUP", C.DIM))
        print(f"  │ {tag:<10} {color(o['key'], C.CYAN)}")
        for v, s in zip(o["values"], o["sources"]):
            mark = color("◀ wins", C.GREEN) if s == o["winner"] else ""
            print(f"  │      {v:<14} {color(s, C.DIM)} {mark}")
    if report["interfaces"]:
        section("Per-Interface Overrides")
        rows = [[i["family"], i["iface"], i["param"], i["all"], i["value"], i["semantics"],
                 i["effective"], color("ok", C.GREEN) if i["ok"] == "yes" else color("WEAK", C.RED)]
                for i in report["interfaces"]]
        table(["Fam", "Iface", "Param", "all", "iface", "Rule", "Eff", "State"], rows)

def render_report(report: Dict[str, Any], min_sev: str = "info", show_pass: bool = False,
                  verbose: bool = True) -> None:
    print_header("OSysctl Audit — " + report["root"])
    render_summary(report)
    render_files(report)
    render_findings(report, min_sev, show_pass, verbose=verbose)
    if report["drift"] or report["live"]["available"]:
        render_drift(report)
    if report["overrides"] or report["interfaces"]:
        render_overrides(report)
    render_grade(report)
    top = top_actions(report, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")
            if x["fix"]:
                print(f"  │      {color(x['fix'], C.GREEN)}")
    print()
    info(f"Audit completed in {report['elapsed']}s — read-only, nothing was modified.")
    print(accepted_text(report), end="")

def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    fails = [f for f in report["findings"] if f["status"] == "fail"]
    fails.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["id"]))
    return fails[:n]
