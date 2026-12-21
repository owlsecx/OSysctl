

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, os
from .collection import _in_root
from .parser import key_to_proc
from .rules import RULES, _IFACE_SEMANTICS, norm_value

# ═══════════════════════════════════════════════════════════════
# LIVE STATE (/proc/sys) READER
# ═══════════════════════════════════════════════════════════════

def _read_proc_value(base: Path, key: str) -> Optional[str]:
    p = base / key_to_proc(key)
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return norm_value(f.read(4096))
    except (OSError, ValueError):
        return None

def list_interfaces(base: Path, family: str = "ipv4") -> List[str]:
    d = base / "net" / family / "conf"
    try:
        return sorted(x for x in os.listdir(d) if x not in ("all", "default"))
    except OSError:
        return []

def read_live(root: str = "/", keys: Optional[List[str]] = None) -> Dict[str, Any]:
    """Read only the keys we care about (fast, read-only)."""
    base = _in_root(root, "/proc/sys")
    live: Dict[str, str] = {}
    if not base.is_dir():
        return {"available": False, "values": live, "base": str(base), "interfaces": {}}
    wanted = set(keys or []) | {r["key"] for r in RULES}
    ifaces = {"ipv4": list_interfaces(base, "ipv4"), "ipv6": list_interfaces(base, "ipv6")}
    for fam, names in ifaces.items():
        for ifn in names:
            for param in _IFACE_SEMANTICS:
                wanted.add("net." + fam + ".conf." + ifn.replace(".", "/") + "." + param)
    for k in sorted(wanted):
        if any(ch in k for ch in "*?["):
            continue
        v = _read_proc_value(base, k)
        if v is not None:
            live[k] = v
    return {"available": True, "values": live, "base": str(base), "interfaces": ifaces}

def live_key_exists(root: str, key: str) -> Optional[bool]:
    base = _in_root(root, "/proc/sys")
    if not base.is_dir():
        return None
    return (base / key_to_proc(key)).exists()
