

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, datetime, hashlib, os, stat
from .config import CONFIG
from .parser import parse_sysctl_text

# ═══════════════════════════════════════════════════════════════
# FILE COLLECTION (systemd-sysctl / procps order emulation)
# ═══════════════════════════════════════════════════════════════

SYSCTL_D_DIRS: List[str] = [
    "/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d", "/lib/sysctl.d",
]
SYSCTL_CONF = "/etc/sysctl.conf"

def _in_root(root: str, path: str) -> Path:
    if root in ("", "/"):
        return Path(path)
    return Path(root) / path.lstrip("/")

def _resolve_in_root(root: str, p: Path, depth: int = 0) -> Tuple[Optional[Path], bool]:
    """Resolve symlinks *inside* root. Returns (path, masked)."""
    if depth > 16:
        return None, False
    try:
        if p.is_symlink():
            tgt = os.readlink(p)
            if tgt in ("/dev/null",):
                return None, True
            if os.path.isabs(tgt):
                nxt = _in_root(root, tgt)
            else:
                nxt = p.parent / tgt
            return _resolve_in_root(root, Path(os.path.normpath(str(nxt))), depth + 1)
    except OSError:
        return None, False
    return p, False

def _read_text_safely(p: Path, limit_kb: int) -> Tuple[Optional[str], str]:
    try:
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > limit_kb * 1024:
            return None, "file larger than " + str(limit_kb) + " KiB — skipped"
        with open(p, "rb") as f:
            data = f.read()
        return data.decode("utf-8", "replace"), ""
    except PermissionError:
        return None, "permission denied"
    except OSError as e:
        return None, str(e)

def _file_meta(p: Path) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    try:
        st = p.stat()
        meta = {"mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid, "gid": st.st_gid,
                "size": st.st_size, "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "world_writable": bool(st.st_mode & stat.S_IWOTH),
                "group_writable": bool(st.st_mode & stat.S_IWGRP)}
    except OSError:
        pass
    return meta

def collect_files(root: str = "/", extra: Optional[List[str]] = None,
                  scan_system: bool = True) -> Dict[str, Any]:
    """Return the ordered list of config files exactly as systemd-sysctl would apply them."""
    limit = int(CONFIG.get("max_file_kb", 1024))
    chosen: Dict[str, Dict[str, Any]] = {}
    masked: List[Dict[str, str]] = []
    shadowed: List[Dict[str, str]] = []
    errors: List[Dict[str, str]] = []
    if scan_system:
        for d in SYSCTL_D_DIRS:
            dp = _in_root(root, d)
            try:
                names = sorted(os.listdir(dp))
            except FileNotFoundError:
                continue
            except OSError as e:
                errors.append({"path": str(dp), "error": str(e)})
                continue
            for name in names:
                if not name.endswith(".conf"):
                    continue
                full = dp / name
                if name in chosen:
                    shadowed.append({"path": d + "/" + name, "by": chosen[name]["display"]})
                    continue
                real, is_masked = _resolve_in_root(root, full)
                entry = {"name": name, "display": d + "/" + name, "path": full,
                         "real": real, "masked": is_masked}
                if is_masked or (real is not None and real.exists() and _safe_size(real) == 0
                                 and d == "/etc/sysctl.d" and full.is_symlink()):
                    masked.append({"path": d + "/" + name})
                    entry["masked"] = True
                chosen[name] = entry
    ordered = [chosen[n] for n in sorted(chosen)]
    files: List[Dict[str, Any]] = []
    seen_real: Dict[str, str] = {}
    for e in ordered:
        if e["masked"]:
            continue
        if e["real"] is None:
            errors.append({"path": e["display"], "error": "dangling symlink"})
            continue
        rk = str(e["real"].resolve()) if e["real"].exists() else str(e["real"])
        if rk in seen_real:
            shadowed.append({"path": e["display"], "by": seen_real[rk] + " (same file via symlink)"})
            continue
        seen_real[rk] = e["display"]
        files.append({"display": e["display"], "path": e["real"]})
    if scan_system:
        sc = _in_root(root, SYSCTL_CONF)
        real, is_masked = _resolve_in_root(root, sc)
        if real is not None and real.exists():
            rk = str(real.resolve())
            if rk in seen_real:
                shadowed.append({"path": SYSCTL_CONF, "by": seen_real[rk] + " (already applied)"})
            else:
                seen_real[rk] = SYSCTL_CONF
                files.append({"display": SYSCTL_CONF, "path": real})
    for x in extra or []:
        p = Path(x).expanduser()
        files.append({"display": str(p), "path": p})
    parsed: List[Dict[str, Any]] = []
    for f in files:
        text, why = _read_text_safely(f["path"], limit)
        meta = _file_meta(f["path"])
        if text is None:
            errors.append({"path": f["display"], "error": why})
            parsed.append({"display": f["display"], "entries": [], "issues": [], "meta": meta,
                           "error": why})
            continue
        res = parse_sysctl_text(text, f["display"])
        parsed.append({"display": f["display"], "entries": res["entries"], "issues": res["issues"],
                       "meta": meta, "error": "",
                       "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()})
    return {"files": parsed, "masked": masked, "shadowed": shadowed, "errors": errors}

def _safe_size(p: Path) -> int:
    try:
        return p.stat().st_size
    except OSError:
        return -1
