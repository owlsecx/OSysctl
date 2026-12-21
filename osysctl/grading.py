

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, hashlib
from .finding_model import CATEGORIES, SEVERITIES, _SEV_WEIGHT
from .ui import C

# ═══════════════════════════════════════════════════════════════
# GRADING
# ═══════════════════════════════════════════════════════════════

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "F": C.RED + C.BOLD}

_GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_grade(findings: List[Dict[str, str]],
                  rule_rows: List[Dict[str, Any]]) -> Tuple[Dict[str, int], Dict[str, Any]]:
    tot: Dict[str, int] = {c: 0 for c in CATEGORIES}
    got: Dict[str, int] = {c: 0 for c in CATEGORIES}
    for r in rule_rows:
        if r["status"] not in ("pass", "fail"):
            continue
        w = max(1, _SEV_WEIGHT.get(r["rule"]["severity"], 1))
        cat = r["rule"]["category"]
        tot[cat] += w
        if r["status"] == "pass":
            got[cat] += w
    # config hygiene: start at 100, subtract per non-rule finding
    cfg_pen = 0
    for f in findings:
        if f["category"] == "config" and f["status"] == "fail":
            cfg_pen += {"critical": 40, "high": 25, "medium": 12, "low": 5}.get(f["severity"], 0)
    subs: Dict[str, int] = {}
    for c in CATEGORIES:
        if c == "config":
            subs[c] = max(0, 100 - cfg_pen)
        elif tot[c]:
            subs[c] = int(round(100.0 * got[c] / tot[c]))
        else:
            subs[c] = 100
    wsum = sum(w for _, w in CATEGORIES.values())
    score = sum(subs[c] * CATEGORIES[c][1] for c in CATEGORIES) / float(wsum)
    fails = [f for f in findings if f["status"] == "fail"]
    n_crit = sum(1 for f in fails if f["severity"] == "critical")
    n_high = sum(1 for f in fails if f["severity"] == "high")
    letter = _letter(score)
    caps: List[str] = []
    if n_crit and _GRADE_ORDER.index(letter) > _GRADE_ORDER.index("D"):
        letter = "D"; caps.append("critical finding caps grade at D")
    if n_high >= 3 and _GRADE_ORDER.index(letter) > _GRADE_ORDER.index("C"):
        letter = "C"; caps.append("≥3 high findings cap grade at C")
    if letter == "A+" and n_high:
        letter = "A"; caps.append("A+ requires zero high findings")
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return subs, {"grade": letter, "score": round(score, 1), "caps": caps, "counts": counts,
                  "fail_total": len(fails)}

def audit_fingerprint(report: Dict[str, Any]) -> str:
    h = hashlib.sha256()
    for k, v in sorted(report.get("effective", {}).items()):
        h.update((k + "=" + v["value"] + "\n").encode())
    return h.hexdigest()[:16]
