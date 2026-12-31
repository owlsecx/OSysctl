

from __future__ import annotations
from .deps import Dict, List, Tuple
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD,
    "high":     C.RED + C.BOLD,
    "medium":   C.ORANGE,
    "low":      C.YELLOW,
    "info":     C.BLUE,
    "pass":     C.GREEN,
}

_SEV_WEIGHT: Dict[str, int] = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0, "pass": 0}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, Tuple[str, int]] = {
    "network":    ("IPv4 Networking",          22),
    "ipv6":       ("IPv6 Networking",          12),
    "memory":     ("Memory & Info Leaks",      22),
    "kernel":     ("Kernel Attack Surface",    22),
    "filesystem": ("Filesystem Protections",   14),
    "config":     ("Config Hygiene",            8),
}

def sev_label(sev: str) -> str:
    return color(f"{sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def finding(fid: str, category: str, severity: str, title: str, key: str = "",
            expected: str = "", observed: str = "", source: str = "", detail: str = "",
            fix: str = "", cwe: str = "", mitre: str = "", status: str = "fail") -> Dict[str, str]:
    return {
        "id": fid, "category": category, "severity": severity, "status": status,
        "title": title, "key": key, "expected": expected, "observed": observed,
        "source": source, "detail": detail, "fix": fix, "cwe": cwe, "mitre": mitre,
    }
