from __future__ import annotations

from typing import Any, Callable, Dict, List

from .grading import compute_grade
from .rules import rule_by_key

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    where, _, line = str(f.get("source") or "").partition(" (glob ")[0].rpartition(":")
    if not line.isdigit():
        where, line = str(f.get("source") or ""), "0"
    seen = " ".join(x for x in (f.get("key"), "expected " + f["expected"] if f.get("expected") else "",
                                "observed " + f["observed"] if f.get("observed") else "") if x)
    return {"rule": f["id"], "severity": f["severity"], "title": f["title"], "file": where, "line": int(line),
            "target": str(f.get("key") or ""), "evidence": seen, "detail": str(f.get("detail") or ""),
            "fix": str(f.get("fix") or ""), "refs": " / ".join(x for x in (f.get("cwe"), f.get("mitre")) if x)}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, graded again."""
    kept = [f for f in rep["findings"] if f["severity"] == "pass" or keep(_plain(f))]
    gone = {f["id"] for f in rep["findings"]} - {f["id"] for f in kept}
    rows = [{"rule": rule_by_key(r["key"]), "status": "accepted" if r["id"] in gone else r["status"]}
            for r in rep["rules"]]
    subs, grade = compute_grade(kept, rows)
    return dict(rep, findings=kept, subscores=subs, grade=grade)


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": "" if rep["root"] == "/" else rep["root"],
            "score": rep["grade"]["score"], "grade": rep["grade"]["grade"],
            "targets": [["file", f["path"], ""] for f in rep.get("files") or []], "notes": []}
