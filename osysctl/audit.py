

from __future__ import annotations
from .deps import Any, Dict, List, Optional, os, re, time
from .collection import collect_files
from .config import BASELINES, CONFIG
from .constants import __version__
from .finding_model import _SEV_RANK, finding
from .grading import compute_grade
from .live import live_key_exists, read_live
from .merge import _weaker, merge_entries
from .rules import RULES, _IFACE_SEMANTICS, check_spec, expectation, first_int, human_spec, norm_value, recommended_value, rule_by_key
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════

def _src(rec: Optional[Dict[str, Any]]) -> str:
    if not rec:
        return ""
    s = str(rec.get("source", "")) + ":" + str(rec.get("line", ""))
    if rec.get("via_glob"):
        s += " (glob " + rec["via_glob"] + ")"
    return s

def fix_line(key: str, value: str) -> str:
    return key + " = " + value

def audit(root: str = "/", confs: Optional[List[str]] = None, scan_system: bool = True,
          use_live: bool = False, baseline: Optional[str] = None,
          live_override: Optional[Dict[str, str]] = None,
          check_perms: Optional[bool] = None) -> Dict[str, Any]:
    baseline = baseline or CONFIG.get("baseline", "cis")
    if baseline not in BASELINES:
        baseline = "cis"
    if check_perms is None:
        check_perms = bool(CONFIG.get("check_perms", True))
    t0 = time.time()
    coll = collect_files(root, confs, scan_system)
    live: Dict[str, Any] = {"available": False, "values": {}, "interfaces": {}, "base": ""}
    if live_override is not None:
        live = {"available": True, "values": dict(live_override), "interfaces": {},
                "base": "<snapshot>"}
    elif use_live:
        live = read_live(root)
    merged = merge_entries(coll["files"], list(live["values"].keys()))
    hist, eff = merged["history"], merged["effective"]
    lv: Dict[str, str] = live["values"]
    findings: List[Dict[str, str]] = []
    rule_rows: List[Dict[str, Any]] = []

    # ── 1. rule evaluation ──
    for rule in RULES:
        spec = expectation(rule, baseline)
        key = rule["key"]
        prec = eff.get(key)
        pval = prec["value"] if prec else None
        lval = lv.get(key) if live["available"] else None
        if live["available"] and lval is not None:
            observed, origin = lval, "live"
        elif pval is not None:
            observed, origin = pval, "persistent"
        elif rule["kdefault"] is not None:
            observed, origin = rule["kdefault"], "kernel-default"
        else:
            observed, origin = None, "unset"
        row = {"rule": rule, "spec": spec, "persistent": pval, "live": lval,
               "observed": observed, "origin": origin, "source": _src(prec), "status": "n/a"}
        rule_rows.append(row)
        if not spec:
            if observed is not None and rule["severity"] == "info":
                findings.append(finding(rule["id"], rule["category"], "info", rule["title"], key,
                                        "—", observed, _src(prec) or origin,
                                        rule["why"], "", rule["cwe"], rule["mitre"], status="info"))
            continue
        if live["available"] and lval is None and pval is None:
            row["status"] = "absent"
            findings.append(finding(rule["id"], rule["category"], "info",
                                    rule["title"] + " — key not present on this kernel", key,
                                    human_spec(spec), "absent", "live",
                                    "The running kernel does not expose " + key +
                                    "; the control may be compiled out or named differently.",
                                    "", rule["cwe"], rule["mitre"], status="info"))
            continue
        passed, why = check_spec(spec, observed)
        rec = recommended_value(spec, rule)
        detail = rule["why"]
        if origin == "kernel-default":
            detail += " (Value is the typical kernel default — not set in any config file.)"
        if rule["note"]:
            detail += " Note: " + rule["note"]
        if spec == "core" and observed is not None:
            detail += " Observed: " + why + "."
        if passed:
            row["status"] = "pass"
            findings.append(finding(rule["id"], rule["category"], "pass", rule["title"], key,
                                    human_spec(spec), str(observed), _src(prec) or origin,
                                    detail, "", rule["cwe"], rule["mitre"], status="pass"))
        else:
            row["status"] = "fail"
            findings.append(finding(rule["id"], rule["category"], rule["severity"], rule["title"],
                                    key, human_spec(spec),
                                    "unset" if observed is None else str(observed),
                                    _src(prec) or origin, detail, fix_line(key, rec),
                                    rule["cwe"], rule["mitre"]))
        # ── runtime-only hardening (live passes but persistent config does not) ──
        if live["available"] and lval is not None:
            p_ok = check_spec(spec, pval)[0] if pval is not None else False
            l_ok = check_spec(spec, lval)[0]
            if l_ok and not p_ok:
                findings.append(finding(
                    "OSC-DRF-002", "config", "low", "Hardened at runtime only: " + key, key,
                    human_spec(spec), "live=" + lval + " persistent=" + (pval if pval is not None else "unset"),
                    _src(prec) or "no config entry",
                    "The running value is compliant but nothing in sysctl.d keeps it after "
                    "reboot (or a file sets a weaker value).", fix_line(key, rec),
                    "CWE-1188", "T1562"))

    # ── 2. drift live vs persistent (all persisted keys) ──
    drift: List[Dict[str, str]] = []
    if live["available"]:
        for key, prec in sorted(eff.items()):
            lval = lv.get(key)
            if lval is None:
                exists = live_key_exists(root, key) if live_override is None else (key in lv)
                if exists is False:
                    sev = "low" if not prec.get("ignore_fail") else "info"
                    findings.append(finding(
                        "OSC-CFG-004", "config", sev, "Configured key does not exist: " + key, key,
                        "existing key", "missing on running kernel", _src(prec),
                        "Typo, removed knob or module not loaded. sysctl will log an error "
                        "at boot" + (" (suppressed by '-' prefix)." if prec.get("ignore_fail") else "."),
                        "", "CWE-1188", ""))
                continue
            if norm_value(lval) != norm_value(prec["value"]):
                drift.append({"key": key, "persistent": prec["value"], "live": lval,
                              "source": _src(prec)})
                rule = rule_by_key(key)
                spec = expectation(rule, baseline) if rule else None
                sev = "medium"
                if rule and spec:
                    if check_spec(spec, prec["value"])[0] and not check_spec(spec, lval)[0]:
                        sev = "high"
                    elif check_spec(spec, lval)[0]:
                        sev = "low"
                findings.append(finding(
                    "OSC-DRF-001", "config", sev, "Live value drifts from config: " + key, key,
                    prec["value"], lval, _src(prec),
                    "The running kernel does not match persistent configuration — changed "
                    "at runtime (sysctl -w, container runtime, tuned, malware) or the file "
                    "was edited without reload.",
                    "sysctl --system   # or: sysctl -w " + key + "=" + prec["value"].replace(" ", "\\ "),
                    "CWE-1188", "T1562"))

    # ── 3. duplicates / conflicts / weakening overrides ──
    overrides: List[Dict[str, Any]] = []
    for key, recs in sorted(hist.items()):
        if len(recs) < 2:
            continue
        values = [r["value"] for r in recs]
        sources = [_src(r) for r in recs]
        rule = rule_by_key(key)
        spec = expectation(rule, baseline) if rule else None
        kind = "duplicate" if len(set(values)) == 1 else "conflict"
        weakening = False
        if spec and kind == "conflict":
            for a, b in zip(recs, recs[1:]):
                if _weaker(rule, spec, a["value"], b["value"]):
                    weakening = True
        overrides.append({"key": key, "values": values, "sources": sources, "kind": kind,
                          "weakening": weakening, "winner": sources[-1]})
        if weakening:
            findings.append(finding(
                "OSC-OVR-001", "config", "high", "Hardened value overridden by weaker drop-in: " + key,
                key, human_spec(spec), " → ".join(values), " → ".join(sources),
                "An earlier file hardens this key but a later file (lexical order wins) "
                "silently reverts it. Remove or renumber the weaker drop-in.",
                "remove from " + recs[-1]["source"] + ":" + str(recs[-1]["line"]),
                "CWE-1188", "T1562.001"))
        elif kind == "conflict":
            findings.append(finding(
                "OSC-OVR-002", "config", "medium", "Conflicting values across drop-ins: " + key,
                key, "single definition", " → ".join(values), " → ".join(sources),
                "Several files set different values; only the last one applies, which is "
                "fragile and confusing to maintain.", "", "CWE-1188", ""))
        else:
            findings.append(finding(
                "OSC-OVR-003", "config", "info", "Duplicate definition: " + key, key,
                "single definition", values[-1] + " ×" + str(len(values)), " , ".join(sources),
                "Same value defined more than once — harmless but redundant.", "", "", "",
                status="info"))

    # ── 4. per-interface overrides ──
    iface_rows: List[Dict[str, str]] = []
    all_keys = set(eff) | set(lv)
    for k in sorted(all_keys):
        m = re.match(r"^net\.(ipv4|ipv6)\.conf\.([^.]+)\.([a-z_]+)$", k)
        if not m or m.group(2) in ("all", "default"):
            continue
        fam, ifn, param = m.group(1), m.group(2), m.group(3)
        sem = _IFACE_SEMANTICS.get(param)
        all_key = "net." + fam + ".conf.all." + param
        rule = rule_by_key(all_key)
        spec = expectation(rule, baseline) if rule else None
        if not sem or not spec:
            continue
        ival = lv.get(k) if (live["available"] and k in lv) else (eff[k]["value"] if k in eff else None)
        aval = lv.get(all_key) if (live["available"] and all_key in lv) else \
            (eff[all_key]["value"] if all_key in eff else (rule["kdefault"] if rule else None))
        if ival is None or aval is None:
            continue
        a, i_ = first_int(aval), first_int(ival)
        if a is None or i_ is None:
            continue
        if sem == "max":
            effv = max(a, i_)
        elif sem == "and":
            effv = 1 if (a and i_) else 0
        elif sem == "or":
            effv = 1 if (a or i_) else 0
        else:
            effv = i_
        ok_, _ = check_spec(spec, str(effv))
        iface_rows.append({"key": k, "iface": ifn.replace("/", "."), "param": param, "family": fam,
                           "value": ival, "all": aval, "semantics": sem, "effective": str(effv),
                           "ok": "yes" if ok_ else "no"})
        if not ok_ and check_spec(spec, aval)[0]:
            findings.append(finding(
                "OSC-IFC-001", rule["category"], "medium",
                "Interface override weakens " + param + " on " + ifn.replace("/", "."), k,
                human_spec(spec), "iface=" + ival + " all=" + aval + " → effective " + str(effv),
                _src(eff.get(k)) or "live",
                "The global setting is hardened but the per-interface value wins under '" + sem +
                "' semantics, re-opening the exposure on that interface.",
                fix_line(k, recommended_value(spec)), rule["cwe"], rule["mitre"]))

    # ── 5. parser issues & file hygiene ──
    for f in coll["files"]:
        for iss in f["issues"]:
            findings.append(finding(
                "OSC-CFG-001", "config", "low", "Malformed sysctl line", "",
                "key = value", iss["text"], iss["source"] + ":" + str(iss["line"]),
                iss["problem"] + ". sysctl ignores or misreads such lines, so the intended "
                "hardening may never be applied.", "", "CWE-1286", ""))
        meta = f.get("meta") or {}
        if check_perms and meta:
            if meta.get("world_writable"):
                findings.append(finding(
                    "OSC-CFG-002", "config", "high", "World-writable sysctl config", "",
                    "0644 root:root", meta.get("mode", "?"), f["display"],
                    "Any local user can inject kernel parameters applied as root at boot.",
                    "chmod o-w " + f["display"], "CWE-732", "T1547"))
            elif meta.get("uid", 0) != 0 and (root in ("", "/")):
                findings.append(finding(
                    "OSC-CFG-003", "config", "medium", "sysctl config not owned by root", "",
                    "uid 0", "uid " + str(meta.get("uid")), f["display"],
                    "A non-root owner can alter kernel hardening at next boot.",
                    "chown root:root " + f["display"], "CWE-732", "T1547"))
    for e in coll["errors"]:
        findings.append(finding("OSC-CFG-005", "config", "info", "Unreadable config path", "",
                                "readable", e["error"], e["path"],
                                "File could not be read; its settings are not audited.", "", "",
                                "", status="info"))
    for mk in coll["masked"]:
        findings.append(finding("OSC-CFG-006", "config", "info", "Drop-in masked", "",
                                "", "masked (/dev/null or empty)", mk["path"],
                                "A same-named file in a higher-priority directory masks the vendor "
                                "drop-in; confirm the vendor hardening was not lost.", "", "", "",
                                status="info"))
    if not coll["files"]:
        findings.append(finding("OSC-CFG-007", "config", "medium", "No sysctl configuration found",
                                "", "≥1 config file", "none", root,
                                "Nothing persists kernel hardening; every value is the kernel "
                                "default or set at runtime only.", "", "CWE-1188", "T1562"))

    findings.sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), x["id"], x["key"]))
    subs, grade = compute_grade(findings, rule_rows)
    return {
        "tool": "OSysctl", "version": __version__, "generated": stamp(),
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "root": root, "baseline": baseline, "scan_system": scan_system,
        "live": {"available": live["available"], "base": live.get("base", ""),
                 "count": len(lv), "interfaces": live.get("interfaces", {})},
        "files": [{"path": f["display"], "entries": len(f["entries"]), "issues": len(f["issues"]),
                   "meta": f.get("meta", {}), "error": f.get("error", ""),
                   "sha256": f.get("sha256", "")} for f in coll["files"]],
        "masked": coll["masked"], "shadowed": coll["shadowed"],
        "effective": {k: {"value": v["value"], "source": _src(v)} for k, v in sorted(eff.items())},
        "rules": [{"id": r["rule"]["id"], "key": r["rule"]["key"], "category": r["rule"]["category"],
                   "severity": r["rule"]["severity"], "expected": human_spec(r["spec"]),
                   "persistent": r["persistent"], "live": r["live"], "observed": r["observed"],
                   "origin": r["origin"], "status": r["status"], "source": r["source"]}
                  for r in rule_rows],
        "drift": drift, "overrides": overrides, "interfaces": iface_rows,
        "findings": findings, "subscores": subs, "grade": grade,
        "elapsed": round(time.time() - t0, 3),
    }
