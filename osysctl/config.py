

from __future__ import annotations
from .deps import Any, Dict, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OSysctl"
_CONFIG_FILE  = _APP_DIR / "config.json"
_SNAP_DIR     = _APP_DIR / "snapshots"

BASELINES: Dict[str, str] = {
    "cis":  "CIS Distribution Independent Linux / Debian / RHEL benchmarks",
    "stig": "DISA STIG — General Purpose OS & RHEL/Ubuntu SRG sysctl items",
    "kspp": "Kernel Self Protection Project recommended settings",
    "all":  "Strictest expectation across CIS + STIG + KSPP",
}

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "baseline":      "cis",
    "use_live":      True,
    "min_severity":  "info",
    "show_pass":     False,
    "check_perms":   True,
    "max_file_kb":   1024,
    "save_dir":      str(_APP_DIR),
    "clipboard":     True,
    "remediation_file": "60-owl-hardening.conf",
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    if cfg.get("baseline") not in BASELINES:
        cfg["baseline"] = "cis"
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
