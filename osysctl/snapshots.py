

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, datetime, json, sys
from .config import _SNAP_DIR
from .constants import __version__
from .finding_model import sev_at_least, sev_label
from .grading import _GRADE_ORDER, audit_fingerprint, grade_color
from .rules import norm_value
from .save import _safe_name
from .ui import C, color, err, ok, print_header, section, stamp, table

# ═══════════════════════════════════════════════════════════════
# SNAPSHOTS & DIFF
# ═══════════════════════════════════════════════════════════════

def snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "tool": "OSysctl", "version": __version__, "taken": stamp(), "root": report["root"],
        "baseline": report["baseline"], "grade": report["grade"]["grade"],
        "score": report["grade"]["score"], "fingerprint": audit_fingerprint(report),
        "effective": report["effective"],
        "findings": [{"id": f["id"], "key": f["key"], "severity": f["severity"],
                      "status": f["status"], "title": f["title"], "observed": f["observed"]}
                     for f in report["findings"]],
    }

def default_snapshot_path(report: Dict[str, Any]) -> Path:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    return _SNAP_DIR / ("snapshot-" + _safe_name(report["root"]) + "-" + ts + ".json")

def save_snapshot(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    p = Path(path).expanduser() if path else default_snapshot_path(report)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snapshot(report), indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write snapshot: {e}")
        return None

def load_snapshot(path: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"[ERROR] cannot load snapshot {path}: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict) or "effective" not in data:
        print(f"[ERROR] {path} is not an OSysctl snapshot", file=sys.stderr)
        return None
    if "findings" not in data and isinstance(data.get("grade"), dict):
        data = snapshot(data)  # full JSON report also accepted
    return data

def diff_snapshot(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    cur = snapshot(report)
    b_eff, c_eff = base.get("effective", {}), cur["effective"]
    changed, added, removed = [], [], []
    for k in sorted(set(b_eff) | set(c_eff)):
        bv = (b_eff.get(k) or {}).get("value")
        cv = (c_eff.get(k) or {}).get("value")
        if bv is None:
            added.append({"key": k, "value": cv})
        elif cv is None:
            removed.append({"key": k, "value": bv})
        elif norm_value(bv) != norm_value(cv):
            changed.append({"key": k, "old": bv, "new": cv})

    def fk(f: Dict[str, Any]) -> str:
        return f["id"] + "|" + f["key"] + "|" + f["title"]

    b_fail = {fk(f): f for f in base.get("findings", []) if f.get("status") == "fail"}
    c_fail = {fk(f): f for f in cur["findings"] if f["status"] == "fail"}
    new_f = [c_fail[k] for k in c_fail if k not in b_fail]
    fixed = [b_fail[k] for k in b_fail if k not in c_fail]
    bg, cg = base.get("grade", "F"), cur["grade"]
    if isinstance(bg, dict):
        bg = bg.get("grade", "F")
    grade_drop = (bg in _GRADE_ORDER and cg in _GRADE_ORDER and
                  _GRADE_ORDER.index(cg) < _GRADE_ORDER.index(bg))
    regression = grade_drop or any(sev_at_least(f["severity"], "medium") for f in new_f)
    return {"base_taken": base.get("taken", "?"), "base_grade": bg, "grade": cg,
            "base_score": base.get("score"), "score": cur["score"],
            "changed": changed, "added": added, "removed": removed,
            "new_findings": new_f, "fixed_findings": fixed, "regression": regression}

def render_diff(d: Dict[str, Any]) -> None:
    print_header("Snapshot Diff")
    print(f"  │ Baseline taken : {d['base_taken']}")
    arrow = color("▼", C.RED) if d["regression"] else color("▲/=", C.GREEN)
    print(f"  │ Grade          : {d['base_grade']} ({d['base_score']}) → "
          f"{color(d['grade'], grade_color(d['grade']))} ({d['score']}) {arrow}")
    if d["changed"]:
        section("Changed values")
        table(["Key", "Old", "New"], [[c["key"], c["old"], color(c["new"], C.ORANGE)] for c in d["changed"]])
    if d["added"]:
        section("Newly configured")
        for a in d["added"]:
            print(f"  │ + {color(a['key'], C.GREEN)} = {a['value']}")
    if d["removed"]:
        section("No longer configured")
        for r in d["removed"]:
            print(f"  │ - {color(r['key'], C.RED)} (was {r['value']})")
    if d["new_findings"]:
        section("New failing checks")
        for f in d["new_findings"]:
            print(f"  │ {sev_label(f['severity'])} {f['title']}")
    if d["fixed_findings"]:
        section("Fixed since baseline")
        for f in d["fixed_findings"]:
            print(f"  │ {color('FIXED   ', C.GREEN)} {f['title']}")
    if not any((d["changed"], d["added"], d["removed"], d["new_findings"], d["fixed_findings"])):
        ok("No differences from baseline.")
    print()
    if d["regression"]:
        err("REGRESSION detected.")
    else:
        ok("No regression.")
