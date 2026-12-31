

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_demo, module_drift, module_explain, module_file, module_grade, module_matrix, module_overrides, module_remediation, module_root, module_rules, module_settings, module_snapshot, module_system
from . import ui
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "System Audit",        "sysctl.conf + sysctl.d (+ live)"),
    ("2",  C.GREEN,   "Quick Grade",         "A+…F score with subscores"),
    ("3",  C.CYAN,    "Audit Root Tree",     "offline --root collected filesystem"),
    ("4",  C.CYAN,    "Audit Single File",   "one sysctl .conf file"),
    ("5",  C.CYAN,    "Live Drift",          "/proc/sys or sysctl -a vs config"),
    ("6",  C.CYAN,    "Override Map",        "duplicates, conflicts, weakening"),
    ("7",  C.CYAN,    "Rule Matrix",         "per-rule persist / live / status"),
    ("8",  C.MAGENTA, "Remediation",         "generate hardening drop-in"),
    ("9",  C.MAGENTA, "Snapshot / Diff",     "baseline & catch regressions"),
    ("10", C.BLUE,    "Rule Catalogue",      "CIS / STIG / KSPP expectations"),
    ("11", C.BLUE,    "Explain Key",         "rationale, CWE, MITRE, fix"),
    ("12", C.BLUE,    "Self-Test",           "synthetic sysctl.d demo"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "baseline, live, severity ..."),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_system,
    "2":  module_grade,
    "3":  module_root,
    "4":  module_file,
    "5":  module_drift,
    "6":  module_overrides,
    "7":  module_matrix,
    "8":  module_remediation,
    "9":  module_snapshot,
    "10": module_rules,
    "11": module_explain,
    "12": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
