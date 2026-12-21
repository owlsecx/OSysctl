

from __future__ import annotations
from .deps import Any, Dict, List, re
from .rules import norm_value

# ═══════════════════════════════════════════════════════════════
# TOLERANT SYSCTL PARSER
# ═══════════════════════════════════════════════════════════════

_KEY_RE = re.compile(r"^[A-Za-z0-9_.*?\[\]/:@+-]+$")

def normalize_key(raw: str) -> str:
    """sysctl accepts 'a.b.c' or 'a/b/c'. If the first separator is '/', slashes
    are the separator and literal dots (e.g. VLAN 'eth0.100') are kept."""
    k = raw.strip()
    if not k:
        return k
    slash, dot = k.find("/"), k.find(".")
    if slash != -1 and (dot == -1 or slash < dot):
        parts = k.strip("/").split("/")
        # protect literal dots inside components by mapping them to '/'
        return ".".join(p.replace(".", "/") for p in parts)
    return k

def key_to_proc(key: str) -> str:
    """Convert a dotted key to a /proc/sys relative path ('/' in components = literal dot)."""
    return "/".join(p.replace("/", ".") for p in key.split("."))

def parse_sysctl_text(text: str, source: str = "<text>") -> Dict[str, Any]:
    """Parse sysctl.conf syntax. Never raises; returns entries + issues."""
    entries: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    if not isinstance(text, str):
        try:
            text = text.decode("utf-8", "replace")
        except Exception:
            text = str(text)
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        raw = lines[i]
        i += 1
        line = raw.replace("\x00", "").strip()
        # tolerate trailing backslash continuation (not standard, but seen in the wild)
        while line.endswith("\\") and i < len(lines):
            line = line[:-1] + lines[i].strip()
            i += 1
            issues.append({"source": source, "line": lineno, "text": raw,
                           "problem": "line continuation '\\' is not supported by sysctl"})
        if not line or line[0] in "#;":
            continue
        ignore_fail = False
        if line.startswith("-"):
            ignore_fail = True
            line = line[1:].lstrip()
        if "=" not in line:
            issues.append({"source": source, "line": lineno, "text": raw.strip()[:160],
                           "problem": "missing '=' separator"})
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        # strip inline comments only when preceded by whitespace (values may contain '#')
        v_clean = re.split(r"\s+[#;]", v, maxsplit=1)[0].strip()
        if v_clean != v.strip():
            issues.append({"source": source, "line": lineno, "text": raw.strip()[:160],
                           "problem": "inline comment — sysctl treats it as part of the value"})
            v_clean = v.strip()  # behave like sysctl: keep it literally
        if not k:
            issues.append({"source": source, "line": lineno, "text": raw.strip()[:160],
                           "problem": "empty key"})
            continue
        if not _KEY_RE.match(k):
            issues.append({"source": source, "line": lineno, "text": raw.strip()[:160],
                           "problem": "key contains invalid characters"})
            continue
        if len(v_clean) >= 2 and v_clean[0] == v_clean[-1] and v_clean[0] in "\"'":
            v_clean = v_clean[1:-1]
        key = normalize_key(k)
        if v_clean == "":
            issues.append({"source": source, "line": lineno, "text": raw.strip()[:160],
                           "problem": "empty value for " + key})
        entries.append({
            "key": key, "value": norm_value(v_clean), "source": source, "line": lineno,
            "ignore_fail": ignore_fail, "glob": any(ch in key for ch in "*?["),
        })
    return {"entries": entries, "issues": issues}

def parse_sysctl_dump(text: str) -> Dict[str, str]:
    """Parse `sysctl -a` style output (key = value) into a live map."""
    out: Dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "sysctl:")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = normalize_key(k.strip())
        if k and _KEY_RE.match(k):
            out[k] = norm_value(v)
    return out
