

from __future__ import annotations
from .deps import Optional
from .audit import fix_line
from .config import BASELINES
from .finding_model import CATEGORIES, sev_label
from .parser import key_to_proc, normalize_key
from .rules import RULES, expectation, human_spec, recommended_value, rule_by_id, rule_by_key, rules_for
from .ui import C, color, err, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RULE LISTING / EXPLAIN
# ═══════════════════════════════════════════════════════════════

def list_rules_text(baseline: Optional[str] = None) -> str:
    out = []
    hdr = "ID".ljust(13) + "SEV".ljust(9) + "KEY".ljust(44) + "CIS".ljust(10) + "STIG".ljust(10) + "KSPP"
    out.append(hdr)
    out.append("-" * len(hdr))
    for r in RULES:
        if baseline and baseline != "all" and not expectation(r, baseline):
            continue
        ex = r["expect"]
        out.append(r["id"].ljust(13) + r["severity"].ljust(9) + r["key"].ljust(44) +
                   human_spec(ex.get("cis")).ljust(10) + human_spec(ex.get("stig")).ljust(10) +
                   human_spec(ex.get("kspp")))
    out.append("")
    out.append(str(len(RULES)) + " rules — " + ", ".join(
        b + ":" + str(len(rules_for(b))) for b in BASELINES))
    return "\n".join(out)

def render_rules(baseline: Optional[str] = None) -> None:
    rows = []
    for r in RULES:
        if baseline and baseline != "all" and not expectation(r, baseline):
            continue
        ex = r["expect"]
        rows.append([r["id"], sev_label(r["severity"]), r["key"], human_spec(ex.get("cis")),
                     human_spec(ex.get("stig")), human_spec(ex.get("kspp")), r["cwe"]])
    table(["ID", "Severity", "Key", "CIS", "STIG", "KSPP", "CWE"], rows, max_col=46)

def explain_key(q: str) -> bool:
    q = q.strip()
    rule = rule_by_id(q) or rule_by_key(normalize_key(q))
    if not rule:
        cands = [r for r in RULES if q.lower() in r["key"].lower() or q.lower() in r["title"].lower()]
        if len(cands) == 1:
            rule = cands[0]
        elif cands:
            warn("Several rules match:")
            for r in cands:
                print(f"  │ {color(r['id'], C.CYAN)} {r['key']}")
            return False
    if not rule:
        err("No rule for '" + q + "'.")
        return False
    print_header(rule["id"] + " — " + rule["key"])
    print(f"  │ Title     : {color(rule['title'], C.WHITE)}")
    print(f"  │ Category  : {CATEGORIES[rule['category']][0]}")
    print(f"  │ Severity  : {sev_label(rule['severity'])}")
    print(f"  │ Kernel def: {rule['kdefault'] if rule['kdefault'] is not None else '—'}")
    print(f"  │ CWE/MITRE : {rule['cwe']}  {rule['mitre']}")
    print(f"  │ /proc path: /proc/sys/{key_to_proc(rule['key'])}")
    section("Baselines")
    for b in ("cis", "stig", "kspp"):
        spec = rule["expect"].get(b)
        val = color(human_spec(spec), C.GREEN) if spec else color("not required", C.DIM)
        print(f"  │ {b.upper():<5} {val}")
    section("Rationale")
    wrap_print(rule["why"])
    if rule["note"]:
        section("Operational note")
        wrap_print(rule["note"], clr=C.ORANGE)
    spec = expectation(rule, "all")
    if spec:
        section("Remediation")
        print("  │ " + color(fix_line(rule["key"], recommended_value(spec)), C.GREEN))
    return True
