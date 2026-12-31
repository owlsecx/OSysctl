

from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Callable, Dict, List, Tuple, csv, datetime, io, json, re, textwrap, timezone
from .config import BASELINES
from .constants import __version__, __website__
from .finding_model import CATEGORIES, _SARIF_LEVEL, sev_at_least
from .grading import audit_fingerprint
from .remediation import build_remediation
from .render import filter_findings
from .rules import rule_by_id

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════

_EXPORT_FIELDS = ["id", "severity", "status", "category", "key", "expected", "observed",
                  "source", "title", "cwe", "mitre", "fix", "detail"]

def report_to_txt(report: Dict[str, Any], min_sev: str = "info", show_pass: bool = False) -> str:
    out: List[str] = []
    g = report["grade"]
    out.append("OSysctl " + __version__ + " — Kernel sysctl Hardening Report")
    out.append("=" * 64)
    out.append("Generated : " + report["generated"])
    out.append("Host      : " + report["host"])
    out.append("Root      : " + report["root"])
    out.append("Baseline  : " + report["baseline"].upper() + " — " + BASELINES[report["baseline"]])
    out.append("Live      : " + ("yes, " + str(report["live"]["count"]) + " keys" if report["live"]["available"] else "no"))
    out.append("Grade     : " + g["grade"] + "  (" + str(g["score"]) + "/100)")
    for cap in g["caps"]:
        out.append("            cap: " + cap)
    out.append("")
    out.append("Subscores")
    for cat, (name, _w) in CATEGORIES.items():
        out.append("  " + name.ljust(26) + str(report["subscores"].get(cat, 0)).rjust(4))
    out.append("")
    out.append("Files (load order)")
    for i, f in enumerate(report["files"], 1):
        out.append("  " + str(i).rjust(2) + ". " + f["path"] + "  [" + str(f["entries"]) + " keys, "
                   + str(f["issues"]) + " bad lines]")
    out.append("")
    ff = filter_findings(report["findings"], min_sev, show_pass)
    out.append("Findings (" + str(len(ff)) + ")")
    out.append("-" * 64)
    for f in ff:
        out.append("[" + ("PASS" if f["status"] == "pass" else f["severity"].upper()) + "] "
                   + f["id"] + "  " + f["title"])
        if f["key"]:
            out.append("    key      : " + f["key"])
            out.append("    expected : " + f["expected"] + "    observed: " + f["observed"])
        if f["source"]:
            out.append("    source   : " + f["source"])
        if f["status"] == "fail":
            if f["cwe"] or f["mitre"]:
                out.append("    refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            if f["fix"]:
                out.append("    fix      : " + f["fix"])
            for ln in textwrap.wrap(f["detail"], 90):
                out.append("    " + ln)
        out.append("")
    if report["drift"]:
        out.append("Drift (persistent → live)")
        for d in report["drift"]:
            out.append("  " + d["key"] + ": " + d["persistent"] + " → " + d["live"] + "   (" + d["source"] + ")")
        out.append("")
    return "\n".join(out) + "\n" + accepted_text(report)

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(report: Dict[str, Any], min_sev: str = "info", show_pass: bool = False) -> str:
    g = report["grade"]
    out: List[str] = []
    out.append("# OSysctl Report — `" + report["root"] + "`")
    out.append("")
    out.append("| Item | Value |")
    out.append("|---|---|")
    out.append("| Generated | " + report["generated"] + " |")
    out.append("| Host | " + _md_esc(report["host"]) + " |")
    out.append("| Baseline | **" + report["baseline"].upper() + "** — " + BASELINES[report["baseline"]] + " |")
    out.append("| Live state | " + ("yes" if report["live"]["available"] else "no") + " |")
    out.append("| Grade | **" + g["grade"] + "** (" + str(g["score"]) + "/100) |")
    out.append("")
    out.append("## Subscores")
    out.append("")
    out.append("| Category | Score |")
    out.append("|---|---:|")
    for cat, (name, _w) in CATEGORIES.items():
        out.append("| " + name + " | " + str(report["subscores"].get(cat, 0)) + " |")
    out.append("")
    out.append("## Findings")
    out.append("")
    out.append("| Severity | ID | Key | Expected | Observed | Source | CWE | MITRE |")
    out.append("|---|---|---|---|---|---|---|---|")
    for f in filter_findings(report["findings"], min_sev, show_pass):
        sev = "PASS" if f["status"] == "pass" else f["severity"].upper()
        out.append("| " + " | ".join(_md_esc(x) for x in (
            sev, f["id"], f["key"] or f["title"], f["expected"], f["observed"], f["source"],
            f["cwe"], f["mitre"])) + " |")
    out.append("")
    if report["drift"]:
        out.append("## Live vs persistent drift")
        out.append("")
        out.append("| Key | Persistent | Live | Source |")
        out.append("|---|---|---|---|")
        for d in report["drift"]:
            out.append("| " + " | ".join(_md_esc(x) for x in (d["key"], d["persistent"], d["live"], d["source"])) + " |")
        out.append("")
    out.append("## Remediation drop-in")
    out.append("")
    out.append("```ini")
    out.append(build_remediation(report).rstrip())
    out.append("```")
    out.append("")
    out.append("_Generated by OSysctl " + __version__ + " — " + __website__ + "_")
    return "\n".join(out) + "\n" + accepted_text(report, "md")

def _jsonable(report: Dict[str, Any]) -> Dict[str, Any]:
    r = dict(report)
    r["fingerprint"] = audit_fingerprint(report)
    return r

def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(_jsonable(report), indent=2, default=str, ensure_ascii=False)

def report_to_csv(report: Dict[str, Any], min_sev: str = "info", show_pass: bool = True) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["root", "baseline", "grade"] + _EXPORT_FIELDS)
    for f in filter_findings(report["findings"], min_sev, show_pass):
        w.writerow([report["root"], report["baseline"], report["grade"]["grade"]] +
                   [f.get(k, "") for k in _EXPORT_FIELDS])
    return buf.getvalue()

def _sarif_uri(src: str) -> Tuple[str, int]:
    m = re.match(r"^(.*?):(\d+)", src or "")
    if m and m.group(1).startswith("/"):
        return m.group(1), int(m.group(2))
    return "", 0

def report_to_sarif(report: Dict[str, Any], min_sev: str = "low") -> str:
    rules_meta: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in report["findings"]:
        if f["status"] != "fail" or not sev_at_least(f["severity"], min_sev):
            continue
        rid = f["id"]
        if rid not in rules_meta:
            rule = rule_by_id(rid)
            tags = ["security", "sysctl", f["category"]]
            if f["cwe"]:
                tags.append("external/cwe/" + f["cwe"].lower())
            if f["mitre"]:
                tags.append("mitre/" + f["mitre"])
            rules_meta[rid] = {
                "id": rid,
                "name": re.sub(r"[^A-Za-z0-9]", "", (rule["title"] if rule else f["title"]).title())[:60],
                "shortDescription": {"text": rule["title"] if rule else f["title"].split(":")[0]},
                "fullDescription": {"text": rule["why"] if rule else f["detail"]},
                "help": {"text": (f["fix"] or "See OSysctl documentation.")},
                "properties": {"tags": tags,
                               "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                     "low": "3.0"}.get(f["severity"], "1.0")},
            }
        uri, line = _sarif_uri(f["source"].split(" → ")[-1])
        res: Dict[str, Any] = {
            "ruleId": rid, "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (" — expected " + f["expected"] + ", observed " + f["observed"]
                                              if f["key"] else "")},
            "properties": {"key": f["key"], "severity": f["severity"], "fix": f["fix"]},
        }
        if uri:
            res["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": "file://" + uri},
                "region": {"startLine": max(1, line)}}}]
        else:
            res["locations"] = [{"logicalLocations": [{"name": f["key"] or f["title"],
                                                       "kind": "sysctl"}]}]
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OSysctl", "version": __version__,
                                "informationUri": "https://" + __website__,
                                "rules": list(rules_meta.values())}},
            "invocations": [{"executionSuccessful": True, "endTimeUtc":
                             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
            "properties": {"baseline": report["baseline"], "grade": report["grade"]["grade"],
                           "score": report["grade"]["score"], "root": report["root"]},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[str, Callable[[Dict[str, Any]], str]]] = {
    "txt":   (".txt",   lambda r: report_to_txt(r)),
    "md":    (".md",    lambda r: report_to_md(r)),
    "json":  (".json",  report_to_json),
    "csv":   (".csv",   lambda r: report_to_csv(r)),
    "sarif": (".sarif", lambda r: report_to_sarif(r)),
    "html":  (".html",  lambda r: report_to_html(r)),
}
