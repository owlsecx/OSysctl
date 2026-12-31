

from __future__ import annotations
from .deps import List, Path, Tuple, hashlib, json, os, shutil, tempfile, traceback
from .audit import audit
from .export import EXPORTERS
from .parser import parse_sysctl_text
from .remediation import build_remediation
from .render import render_grade
from .ui import err, info, ok, print_header

# ═══════════════════════════════════════════════════════════════
# SELF-TEST (--demo)
# ═══════════════════════════════════════════════════════════════

_DEMO_HARDENED = """# 50-owl-hardened.conf — vendor hardening drop-in
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
net.ipv4.tcp_syncookies = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
kernel.yama.ptrace_scope = 2
"""

_DEMO_WEAK = """# 99-local-tuning.conf — weak 'performance' tweaks
net.ipv4.ip_forward = 1
net/ipv4/conf/all/rp_filter = 0
-net.ipv4.conf.default.rp_filter=0
kernel.kptr_restrict = 0
kernel.randomize_va_space = 0
net.ipv4.conf.eth0.accept_redirects = 1
fs.protected_symlinks = 1
this line is garbage
 = orphan value
kernel.this_key_does_not_exist = 1
\x00\xff binary junk = ???
"""

_DEMO_SYSCTL_CONF = """# /etc/sysctl.conf
net.ipv4.conf.all.accept_redirects = 0
"""

def _demo_write(root: Path) -> None:
    (root / "etc" / "sysctl.d").mkdir(parents=True)
    (root / "usr" / "lib" / "sysctl.d").mkdir(parents=True)
    (root / "etc" / "sysctl.d" / "50-owl-hardened.conf").write_text(_DEMO_HARDENED, encoding="utf-8")
    (root / "etc" / "sysctl.d" / "99-local-tuning.conf").write_text(_DEMO_WEAK, encoding="utf-8")
    (root / "etc" / "sysctl.conf").write_text(_DEMO_SYSCTL_CONF, encoding="utf-8")
    # vendor file shadowed by /etc copy of the same name
    (root / "usr" / "lib" / "sysctl.d" / "50-owl-hardened.conf").write_text("kernel.sysrq = 1\n",
                                                                             encoding="utf-8")
    # symlink 99-sysctl.conf → ../sysctl.conf must not be applied twice
    try:
        os.symlink("../sysctl.conf", root / "etc" / "sysctl.d" / "99-sysctl.conf")
    except OSError:
        pass
    # fake live tree: ip_forward reset to 0 at runtime (drift), ASLR still off
    live = {"net/ipv4/ip_forward": "0", "kernel/randomize_va_space": "0",
            "kernel/kptr_restrict": "0", "net/ipv4/conf/all/rp_filter": "0",
            "net/ipv4/conf/all/accept_redirects": "0", "fs/protected_symlinks": "1"}
    for rel, val in live.items():
        p = root / "proc" / "sys" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(val + "\n", encoding="utf-8")
    p = root / "proc" / "sys" / "net" / "ipv4" / "conf" / "eth0" / "accept_redirects"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("1\n", encoding="utf-8")

def run_demo(quiet: bool = False) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="osysctl-demo-"))
    results: List[Tuple[str, bool]] = []
    try:
        _demo_write(tmp)
        rep = audit(str(tmp), baseline="cis", use_live=False, check_perms=False)
        fails = {(f["id"], f["key"]) for f in rep["findings"] if f["status"] == "fail"}
        ids = {f["id"] for f in rep["findings"] if f["status"] == "fail"}

        def has(rid: str, key: str = "") -> bool:
            return (rid, key) in fails if key else rid in ids

        checks = [
            ("ip_forward=1 flagged",                 has("OSC-NET-001", "net.ipv4.ip_forward")),
            ("rp_filter=0 flagged ('/' key syntax)", has("OSC-NET-014", "net.ipv4.conf.all.rp_filter")),
            ("default.rp_filter=0 ('-' prefix)",     has("OSC-NET-015", "net.ipv4.conf.default.rp_filter")),
            ("kptr_restrict=0 flagged",              has("OSC-MEM-002", "kernel.kptr_restrict")),
            ("randomize_va_space=0 flagged",         has("OSC-MEM-001", "kernel.randomize_va_space")),
            ("weakening override detected",          has("OSC-OVR-001", "kernel.kptr_restrict")),
            ("malformed lines tolerated + reported", has("OSC-CFG-001")),
            ("ASLR critical caps grade",             rep["grade"]["grade"] in ("D", "F")),
            ("hardened dmesg_restrict passes",       not has("OSC-MEM-003", "kernel.dmesg_restrict")),
            ("/etc shadows /usr/lib drop-in",        any("usr/lib" in s["path"] for s in rep["shadowed"])),
            ("symlinked sysctl.conf applied once",   sum(1 for f in rep["files"]
                                                         if f["path"].endswith("sysctl.conf")) == 1),
            ("duplicate definition noticed",         any(o["key"] == "fs.protected_symlinks"
                                                         for o in rep["overrides"])),
        ]
        rep2 = audit(str(tmp), baseline="cis", use_live=True, check_perms=False)
        ids2 = {(f["id"], f["key"]) for f in rep2["findings"] if f["status"] == "fail"}
        checks += [
            ("live drift ip_forward 1→0 detected",   ("OSC-DRF-001", "net.ipv4.ip_forward") in ids2),
            ("missing live key reported",            ("OSC-CFG-004", "kernel.this_key_does_not_exist") in ids2),
            ("eth0 override weakens accept_redirects",
             ("OSC-IFC-001", "net.ipv4.conf.eth0.accept_redirects") in ids2),
        ]
        for base in ("stig", "kspp", "all"):
            rb = audit(str(tmp), baseline=base, check_perms=False)
            checks.append(("baseline " + base + " evaluates", rb["grade"]["fail_total"] > 0))
        # exporters must all produce output
        for name, (_ext, fn) in EXPORTERS.items():
            try:
                out = fn(rep)
                if name in ("json", "sarif"):
                    json.loads(out)
                checks.append(("export " + name, bool(out)))
            except Exception:
                checks.append(("export " + name, False))
        checks.append(("remediation has exact lines",
                       "kernel.randomize_va_space = 2" in build_remediation(rep)))
        # parser fuzz: random bytes must never raise
        try:
            for seed in range(25):
                blob = hashlib.sha256(str(seed).encode()).digest() * 8
                parse_sysctl_text(blob.decode("latin-1") + "\n=\n==\n.a.=b\n", "fuzz")
            checks.append(("parser fuzz (no exceptions)", True))
        except Exception:
            checks.append(("parser fuzz (no exceptions)", False))
        results = checks
        if not quiet:
            print_header("OSysctl Self-Test (--demo)")
            info("Synthetic tree: " + str(tmp))
            print()
            for name, passed in results:
                (ok if passed else err)(name)
            print()
            render_grade(rep)
    except Exception as e:
        err(f"Self-test crashed: {e}")
        traceback.print_exc()
        return 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    missed = [n for n, p in results if not p]
    print()
    if not tmp.exists():
        info("Temporary tree removed.")
    if missed:
        err(str(len(missed)) + " expected detection(s) missed: " + ", ".join(missed))
        return 3
    ok("All " + str(len(results)) + " self-test checks passed.")
    return 0
