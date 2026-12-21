

from __future__ import annotations
from .deps import Any, Dict, List, Optional, fnmatch
from .rules import RULES, check_spec

# ═══════════════════════════════════════════════════════════════
# MERGE ENGINE — effective persistent state + provenance
# ═══════════════════════════════════════════════════════════════

def _expand_glob(key: str, universe: List[str]) -> List[str]:
    pat = key
    return [k for k in universe if fnmatch.fnmatchcase(k, pat)]

def merge_entries(files: List[Dict[str, Any]], live_keys: Optional[List[str]] = None) -> Dict[str, Any]:
    """Apply entries in order. Glob keys expand against known keys (rules + live + explicit)."""
    history: Dict[str, List[Dict[str, Any]]] = {}
    universe = set(r["key"] for r in RULES) | set(live_keys or [])
    for f in files:
        for e in f["entries"]:
            if not e["glob"]:
                universe.add(e["key"])
    for f in files:
        for e in f["entries"]:
            targets = _expand_glob(e["key"], sorted(universe)) if e["glob"] else [e["key"]]
            for t in targets:
                rec = dict(e)
                rec["key"] = t
                rec["via_glob"] = e["key"] if e["glob"] else ""
                history.setdefault(t, []).append(rec)
    effective = {k: v[-1] for k, v in history.items()}
    return {"history": history, "effective": effective}

def _weaker(rule: Dict[str, Any], spec: str, old: str, new: str) -> bool:
    p_old, _ = check_spec(spec, old)
    p_new, _ = check_spec(spec, new)
    return p_old and not p_new
