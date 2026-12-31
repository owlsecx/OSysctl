

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# RULE DATABASE
# ═══════════════════════════════════════════════════════════════
#
# Expectation mini-language (per baseline):
#   "=V"       value must equal V (whitespace-normalised)
#   ">=N"      first integer field >= N
#   "<=N"      first integer field <= N
#   "in:a,b"   value is one of the listed values
#   "core"     special evaluation for kernel.core_pattern
#
# A rule only applies to a baseline that lists it.

RULES: List[Dict[str, Any]] = []
_RULE_INDEX: Dict[str, Dict[str, Any]] = {}

def R(rid: str, key: str, category: str, severity: str, kdefault: Optional[str],
      expect: Dict[str, str], cwe: str, mitre: str, title: str, why: str,
      note: str = "") -> None:
    rule = {
        "id": rid, "key": key, "category": category, "severity": severity,
        "kdefault": kdefault, "expect": expect, "cwe": cwe, "mitre": mitre,
        "title": title, "why": why, "note": note,
    }
    RULES.append(rule)
    _RULE_INDEX[key] = rule

_ALL3 = ("cis", "stig", "kspp")

def _x(spec: str, bases: Tuple[str, ...] = _ALL3) -> Dict[str, str]:
    return {b: spec for b in bases}

# ── IPv4 networking ───────────────────────────────────────────

R("OSC-NET-001", "net.ipv4.ip_forward", "network", "high", "0", _x("=0"),
  "CWE-284", "T1090",
  "IPv4 packet forwarding disabled",
  "A host that forwards packets can be abused as a pivot or router between "
  "network segments, bypassing perimeter filtering.",
  "Leave enabled only on genuine routers, VPN gateways or container hosts.")

R("OSC-NET-002", "net.ipv4.conf.all.send_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "ICMP redirects not sent (all)",
  "Sending ICMP redirects is only useful on routers; on hosts it leaks topology "
  "and helps an attacker steer traffic.")

R("OSC-NET-003", "net.ipv4.conf.default.send_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "ICMP redirects not sent (default)",
  "The 'default' template applies to interfaces created later (VPN, bridges, "
  "containers); it must be hardened alongside 'all'.")

R("OSC-NET-004", "net.ipv4.conf.all.accept_source_route", "network", "high", "0", _x("=0"),
  "CWE-940", "T1557",
  "Source-routed IPv4 packets rejected (all)",
  "Source routing lets a sender dictate the return path, enabling spoofed "
  "trusted-address traffic and filter bypass.")

R("OSC-NET-005", "net.ipv4.conf.default.accept_source_route", "network", "high", "1", _x("=0"),
  "CWE-940", "T1557",
  "Source-routed IPv4 packets rejected (default)",
  "New interfaces inherit the default template; source routing must be off there too.")

R("OSC-NET-006", "net.ipv4.conf.all.accept_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "ICMP redirects ignored (all)",
  "Accepting ICMP redirects lets an on-path or LAN attacker rewrite the routing "
  "table and intercept traffic (MITM).")

R("OSC-NET-007", "net.ipv4.conf.default.accept_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "ICMP redirects ignored (default)",
  "Interfaces brought up after boot inherit 'default'; redirects must be refused there.")

R("OSC-NET-008", "net.ipv4.conf.all.secure_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "Secure ICMP redirects ignored (all)",
  "'Secure' redirects only require the sender to be a listed gateway, which is "
  "trivially spoofable on a shared segment.")

R("OSC-NET-009", "net.ipv4.conf.default.secure_redirects", "network", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "Secure ICMP redirects ignored (default)",
  "Same as the 'all' setting, for interfaces created later.")

R("OSC-NET-010", "net.ipv4.conf.all.log_martians", "network", "low", "0", _x("=1"),
  "CWE-778", "T1562",
  "Martian packets logged (all)",
  "Logging packets with impossible source addresses gives early warning of "
  "spoofing and misrouting attacks.")

R("OSC-NET-011", "net.ipv4.conf.default.log_martians", "network", "low", "0", _x("=1"),
  "CWE-778", "T1562",
  "Martian packets logged (default)",
  "Ensures later interfaces log martians as well.")

R("OSC-NET-012", "net.ipv4.icmp_echo_ignore_broadcasts", "network", "medium", "1", _x("=1"),
  "CWE-406", "T1498",
  "Broadcast ICMP echo ignored",
  "Answering broadcast pings makes the host a Smurf amplification reflector.")

R("OSC-NET-013", "net.ipv4.icmp_ignore_bogus_error_responses", "network", "low", "1", _x("=1"),
  "CWE-779", "T1562",
  "Bogus ICMP error responses ignored",
  "Prevents log flooding from malformed RFC-1122-violating ICMP errors.")

R("OSC-NET-014", "net.ipv4.conf.all.rp_filter", "network", "medium", "0",
  {"cis": "=1", "stig": "in:1,2", "kspp": "=1"},
  "CWE-290", "T1498",
  "Reverse-path filtering enabled (all)",
  "Strict reverse-path filtering drops packets whose source could not be routed "
  "back through the receiving interface — a core anti-spoofing control.",
  "Loose mode (2) is acceptable for asymmetric routing under STIG.")

R("OSC-NET-015", "net.ipv4.conf.default.rp_filter", "network", "medium", "1",
  {"cis": "=1", "stig": "in:1,2", "kspp": "=1"},
  "CWE-290", "T1498",
  "Reverse-path filtering enabled (default)",
  "Applies reverse-path validation to interfaces created after boot.")

R("OSC-NET-016", "net.ipv4.tcp_syncookies", "network", "medium", "1", _x("=1"),
  "CWE-400", "T1499",
  "TCP SYN cookies enabled",
  "SYN cookies keep the listen queue usable during a SYN-flood denial-of-service.")

R("OSC-NET-017", "net.ipv4.tcp_rfc1337", "network", "low", "0", _x("=1", ("kspp",)),
  "CWE-362", "T1499",
  "TIME-WAIT assassination protection (RFC 1337)",
  "Drops RST packets for sockets in TIME-WAIT, defeating TIME-WAIT assassination hazards.")

R("OSC-NET-018", "net.ipv4.conf.all.proxy_arp", "network", "medium", "0", _x("=0", ("cis", "kspp")),
  "CWE-940", "T1557.002",
  "Proxy ARP disabled (all)",
  "Proxy ARP answers ARP queries on behalf of other hosts and widens the "
  "ARP-spoofing attack surface.")

R("OSC-NET-019", "net.ipv4.conf.default.proxy_arp", "network", "medium", "0", _x("=0", ("cis", "kspp")),
  "CWE-940", "T1557.002",
  "Proxy ARP disabled (default)",
  "Ensures later interfaces do not proxy ARP.")

R("OSC-NET-020", "net.core.bpf_jit_harden", "network", "medium", "0", _x("=2", ("kspp",)),
  "CWE-693", "T1068",
  "BPF JIT hardening for all users",
  "Constant blinding in the BPF JIT defeats JIT-spraying exploitation of "
  "attacker-controlled BPF programs.")

R("OSC-NET-021", "net.ipv4.tcp_timestamps", "network", "low", "1", _x("=0", ("kspp",)),
  "CWE-200", "T1082",
  "TCP timestamps disabled",
  "TCP timestamps leak host uptime / clock skew used for fingerprinting.",
  "Disabling hurts PAWS on very fast links; evaluate before applying.")

R("OSC-NET-022", "net.ipv4.conf.all.arp_ignore", "network", "low", "0", _x(">=1", ("kspp",)),
  "CWE-200", "T1557.002",
  "ARP replies only on the owning interface",
  "Prevents the host answering ARP for addresses configured on other interfaces "
  "(ARP flux / information leak).")

R("OSC-NET-023", "net.ipv4.conf.all.arp_announce", "network", "low", "0", _x("=2", ("kspp",)),
  "CWE-200", "T1557.002",
  "ARP announcements use best local source",
  "Avoids leaking addresses of other interfaces in ARP requests.")

R("OSC-NET-024", "net.ipv4.conf.all.forwarding", "network", "high", "0", _x("=0", ("stig", "kspp")),
  "CWE-284", "T1090",
  "Per-interface IPv4 forwarding disabled (all)",
  "conf.all.forwarding mirrors ip_forward and is set independently by some tools.")

R("OSC-NET-025", "net.ipv4.icmp_echo_ignore_all", "network", "info", "0", {},
  "CWE-200", "T1018",
  "All ICMP echo ignored (informational)",
  "Hiding from ping sweeps is defence-in-depth only; not required by any baseline.")

# ── IPv6 networking ───────────────────────────────────────────

R("OSC-IP6-001", "net.ipv6.conf.all.forwarding", "ipv6", "high", "0", _x("=0"),
  "CWE-284", "T1090",
  "IPv6 forwarding disabled (all)",
  "An IPv6-forwarding host can route traffic past IPv4-only perimeter controls.")

R("OSC-IP6-002", "net.ipv6.conf.default.forwarding", "ipv6", "medium", "0", _x("=0", ("stig", "kspp")),
  "CWE-284", "T1090",
  "IPv6 forwarding disabled (default)",
  "Template for interfaces created after boot.")

R("OSC-IP6-003", "net.ipv6.conf.all.accept_ra", "ipv6", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 router advertisements ignored (all)",
  "Rogue router advertisements let a LAN attacker become the default IPv6 "
  "gateway (SLAAC MITM).",
  "Hosts that rely on SLAAC need RA Guard on the switch instead.")

R("OSC-IP6-004", "net.ipv6.conf.default.accept_ra", "ipv6", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 router advertisements ignored (default)",
  "Applies RA rejection to later interfaces.")

R("OSC-IP6-005", "net.ipv6.conf.all.accept_redirects", "ipv6", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 ICMP redirects ignored (all)",
  "IPv6 redirects allow the same traffic hijacking as IPv4 redirects.")

R("OSC-IP6-006", "net.ipv6.conf.default.accept_redirects", "ipv6", "medium", "1", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 ICMP redirects ignored (default)",
  "Template for later interfaces.")

R("OSC-IP6-007", "net.ipv6.conf.all.accept_source_route", "ipv6", "high", "0", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 source routing rejected (all)",
  "Type-0 routing headers enable amplification and filter bypass (RFC 5095).")

R("OSC-IP6-008", "net.ipv6.conf.default.accept_source_route", "ipv6", "high", "0", _x("=0"),
  "CWE-940", "T1557",
  "IPv6 source routing rejected (default)",
  "Template for later interfaces.")

R("OSC-IP6-009", "net.ipv6.conf.all.accept_ra_defrtr", "ipv6", "low", "1", _x("=0", ("kspp",)),
  "CWE-940", "T1557",
  "Default router not learned from RA (all)",
  "Even when RAs are processed for prefixes, the default route should not be "
  "taken from unauthenticated advertisements.")

R("OSC-IP6-010", "net.ipv6.conf.all.router_solicitations", "ipv6", "low", "-1", _x("=0", ("kspp",)),
  "CWE-200", "T1018",
  "No router solicitations sent",
  "Router solicitations announce the host's presence on the link.")

R("OSC-IP6-011", "net.ipv6.conf.all.use_tempaddr", "ipv6", "low", "0", _x("=2", ("kspp",)),
  "CWE-359", "T1018",
  "IPv6 privacy (temporary) addresses preferred",
  "EUI-64 derived addresses embed the MAC and enable cross-network tracking.")

R("OSC-IP6-012", "net.ipv6.conf.all.max_addresses", "ipv6", "low", "16", _x("<=16", ("kspp",)),
  "CWE-400", "T1499",
  "Bounded number of autoconfigured IPv6 addresses",
  "Limits RA-flood address exhaustion.")

# ── Memory & information leaks ────────────────────────────────

R("OSC-MEM-001", "kernel.randomize_va_space", "memory", "critical", "2", _x("=2"),
  "CWE-330", "T1068",
  "Full ASLR (stack, mmap, VDSO, heap)",
  "Without ASLR, memory-corruption exploits can hard-code addresses; value 2 "
  "also randomises the brk heap.")

R("OSC-MEM-002", "kernel.kptr_restrict", "memory", "high", "0",
  {"cis": ">=1", "stig": ">=1", "kspp": "=2"},
  "CWE-200", "T1068",
  "Kernel pointers hidden from /proc and logs",
  "Leaked kernel addresses (e.g. /proc/kallsyms) defeat KASLR and make kernel "
  "exploits reliable.")

R("OSC-MEM-003", "kernel.dmesg_restrict", "memory", "medium", "0", _x("=1"),
  "CWE-532", "T1082",
  "Kernel log restricted to privileged users",
  "dmesg exposes addresses, hardware details and exploit-oracle messages to any user.")

R("OSC-MEM-004", "vm.mmap_min_addr", "memory", "high", "4096",
  {"stig": ">=65536", "kspp": ">=65536", "cis": ">=4096"},
  "CWE-476", "T1068",
  "Low virtual memory mapping forbidden",
  "Prevents userland mapping the NULL page, neutralising NULL-pointer-dereference "
  "kernel exploits.")

R("OSC-MEM-005", "vm.unprivileged_userfaultfd", "memory", "medium", "0", _x("=0", ("kspp", "stig")),
  "CWE-362", "T1068",
  "userfaultfd restricted to privileged users",
  "userfaultfd is a favourite primitive for winning kernel race conditions (UAF).")

R("OSC-MEM-006", "kernel.printk", "memory", "low", "4 4 1 7", _x("<=3", ("kspp",)),
  "CWE-532", "T1082",
  "Console log level limited",
  "Restricts kernel messages printed to the console during boot / runtime.")

R("OSC-MEM-007", "kernel.perf_event_paranoid", "memory", "medium", "2",
  {"cis": ">=2", "stig": ">=2", "kspp": ">=3"},
  "CWE-200", "T1082",
  "perf events restricted",
  "perf_event_open is a large attack surface and a side-channel source; 3 "
  "(Debian/Android patch) denies it to unprivileged users entirely.")

R("OSC-MEM-008", "vm.mmap_rnd_bits", "memory", "low", "28", _x(">=32", ("kspp",)),
  "CWE-330", "T1068",
  "Maximum mmap ASLR entropy",
  "More randomisation bits make brute-forcing mmap bases impractical (x86_64 max 32).")

R("OSC-MEM-009", "vm.mmap_rnd_compat_bits", "memory", "low", "8", _x(">=16", ("kspp",)),
  "CWE-330", "T1068",
  "Maximum compat (32-bit) mmap entropy",
  "Raises ASLR entropy for 32-bit processes on 64-bit kernels.")

# ── Kernel attack surface ─────────────────────────────────────

R("OSC-KRN-001", "kernel.yama.ptrace_scope", "kernel", "high", "0",
  {"cis": ">=1", "stig": ">=1", "kspp": ">=2"},
  "CWE-269", "T1055.008",
  "ptrace restricted by Yama",
  "Unrestricted ptrace lets any process of the same user read secrets from or "
  "inject code into others (ssh-agent, browsers, password managers).")

R("OSC-KRN-002", "kernel.unprivileged_bpf_disabled", "kernel", "high", "2",
  {"cis": ">=1", "stig": ">=1", "kspp": "=1"},
  "CWE-284", "T1068",
  "Unprivileged eBPF disabled",
  "Unprivileged BPF has produced many verifier escapes leading to root; 1 makes "
  "the restriction permanent until reboot.")

R("OSC-KRN-003", "kernel.kexec_load_disabled", "kernel", "medium", "0", _x("=1", ("stig", "kspp")),
  "CWE-284", "T1014",
  "kexec loading disabled",
  "kexec lets root replace the running kernel, bypassing Secure Boot and module signing.")

R("OSC-KRN-004", "kernel.modules_disabled", "kernel", "medium", "0", _x("=1", ("kspp",)),
  "CWE-284", "T1547.006",
  "Module loading locked after boot",
  "Once all required modules are loaded, blocking further loads stops LKM rootkits.",
  "One-way switch; set late in boot (e.g. via a systemd unit), not in early sysctl.")

R("OSC-KRN-005", "kernel.sysrq", "kernel", "low", "16", _x("=0", ("stig", "kspp")),
  "CWE-284", "T1529",
  "Magic SysRq disabled",
  "SysRq gives anyone at the console (or with /proc/sysrq-trigger) reboot, "
  "kill-all and memory-dump powers.")

R("OSC-KRN-006", "kernel.unprivileged_userns_clone", "kernel", "medium", "1", _x("=0", ("kspp",)),
  "CWE-269", "T1611",
  "Unprivileged user namespaces disabled",
  "User namespaces expose root-only kernel code to unprivileged users; a large "
  "share of recent local privilege escalations required them.",
  "Debian/Ubuntu-specific key; breaks rootless containers and some sandboxes.")

R("OSC-KRN-007", "kernel.panic_on_oops", "kernel", "low", "0", _x("=1", ("kspp",)),
  "CWE-754", "T1068",
  "Panic on kernel oops",
  "Stops an exploit from retrying after a failed attempt left the kernel in an "
  "inconsistent state.")

R("OSC-KRN-008", "kernel.io_uring_disabled", "kernel", "medium", "0", _x(">=1", ("kspp",)),
  "CWE-284", "T1068",
  "io_uring restricted",
  "io_uring has been a prolific source of kernel LPEs; 2 disables it, 1 limits it "
  "to a privileged group.")

R("OSC-KRN-009", "dev.tty.ldisc_autoload", "kernel", "medium", "1", _x("=0", ("kspp",)),
  "CWE-284", "T1068",
  "TTY line-discipline autoload disabled",
  "Prevents unprivileged users auto-loading rarely-used, historically vulnerable "
  "line-discipline modules.")

R("OSC-KRN-010", "dev.tty.legacy_tiocsti", "kernel", "medium", "1", _x("=0", ("kspp",)),
  "CWE-77", "T1059",
  "Legacy TIOCSTI injection disabled",
  "TIOCSTI lets a process push keystrokes into a terminal — classic su/sudo "
  "session hijack.")

R("OSC-KRN-011", "kernel.core_pattern", "kernel", "medium", "core", _x("core"),
  "CWE-78", "T1003",
  "Safe core dump handler",
  "A pipe ('|') handler runs as root for every crash; relative patterns drop "
  "cores (with secrets) into the crashing process's working directory.")

R("OSC-KRN-012", "kernel.core_uses_pid", "kernel", "info", "0", _x("=1", ("stig",)),
  "CWE-200", "T1003",
  "Core dump names include PID",
  "Avoids cores overwriting each other and eases forensic attribution.")

R("OSC-KRN-013", "kernel.ctrl-alt-del", "kernel", "low", "0", _x("=0", ("stig",)),
  "CWE-284", "T1529",
  "Ctrl-Alt-Del handled by init (no hard reboot)",
  "A non-zero value makes the kernel reboot immediately on Ctrl-Alt-Del.")

R("OSC-KRN-014", "kernel.oops_limit", "kernel", "low", "10000", _x("<=100", ("kspp",)),
  "CWE-754", "T1068",
  "Oops limit bounds exploit retries",
  "Panics after N oopses so refcount-overflow style exploits cannot iterate.")

R("OSC-KRN-015", "kernel.warn_limit", "kernel", "low", "0", _x(">=1", ("kspp",)),
  "CWE-754", "T1068",
  "Warn limit bounds exploit retries",
  "Panics after N WARN()s (0 = unlimited).")

R("OSC-KRN-016", "user.max_user_namespaces", "kernel", "info", None, {},
  "CWE-269", "T1611",
  "User namespace ceiling (informational)",
  "0 disables user namespaces on kernels without unprivileged_userns_clone.")

# ── Filesystem protections ────────────────────────────────────

R("OSC-FS-001", "fs.suid_dumpable", "filesystem", "high", "0", _x("=0"),
  "CWE-200", "T1003",
  "No core dumps from setuid programs",
  "Core dumps of privileged processes can contain shadow hashes, keys and tokens.")

R("OSC-FS-002", "fs.protected_hardlinks", "filesystem", "medium", "0", _x("=1"),
  "CWE-59", "T1068",
  "Hardlink protection enabled",
  "Blocks hardlinking to files the user does not own — a classic TOCTOU / "
  "privilege-escalation primitive.")

R("OSC-FS-003", "fs.protected_symlinks", "filesystem", "medium", "0", _x("=1"),
  "CWE-59", "T1068",
  "Symlink protection enabled",
  "Prevents following attacker-owned symlinks in sticky world-writable dirs (/tmp races).")

R("OSC-FS-004", "fs.protected_fifos", "filesystem", "low", "0",
  {"cis": ">=1", "stig": ">=1", "kspp": "=2"},
  "CWE-59", "T1068",
  "FIFO protection in sticky directories",
  "Stops privileged writers opening attacker-owned FIFOs in world-writable dirs.")

R("OSC-FS-005", "fs.protected_regular", "filesystem", "low", "0",
  {"cis": ">=1", "stig": ">=1", "kspp": "=2"},
  "CWE-59", "T1068",
  "Regular-file protection in sticky directories",
  "Stops O_CREAT opens of attacker-pre-created files in world-writable dirs.")

R("OSC-FS-006", "fs.binfmt_misc.status", "filesystem", "info", None, {},
  "CWE-284", "T1546",
  "binfmt_misc handlers (informational)",
  "binfmt_misc interpreters can be abused for persistence.")

# Per-interface combination semantics (Documentation/networking/ip-sysctl.rst)
#   max : effective = max(all, iface)
#   and : enabled only if all AND iface are enabled
#   or  : enabled if all OR iface is enabled
_IFACE_SEMANTICS: Dict[str, str] = {
    "rp_filter":           "max",
    "accept_source_route": "and",
    "accept_redirects":    "or",    # host (non-forwarding) case: IN_DEV_ORCONF
    "secure_redirects":    "or",
    "send_redirects":      "or",
    "log_martians":        "or",
    "proxy_arp":           "or",
    "arp_ignore":          "max",
    "forwarding":          "iface",
}

_KNOWN_EXTRA_PREFIXES = ("net.", "kernel.", "vm.", "fs.", "dev.", "user.", "abi.", "debug.",
                         "crypto.", "sunrpc.")

def rule_by_key(key: str) -> Optional[Dict[str, Any]]:
    return _RULE_INDEX.get(key)

def rule_by_id(rid: str) -> Optional[Dict[str, Any]]:
    rid = rid.upper()
    for r in RULES:
        if r["id"] == rid:
            return r
    return None

def _spec_strength(spec: str) -> int:
    """Rough strictness ordering used to merge baselines into 'all'."""
    m = re.match(r"^(>=|<=|=)(-?\d+)$", spec)
    if m:
        op, n = m.group(1), int(m.group(2))
        if op == ">=":
            return n
        if op == "<=":
            return -n
        return 10_000 + abs(n)
    if spec.startswith("in:"):
        return 5_000 - len(spec.split(","))
    return 0

def expectation(rule: Dict[str, Any], baseline: str) -> Optional[str]:
    ex = rule.get("expect") or {}
    if baseline == "all":
        specs = list(ex.values())
        if not specs:
            return None
        return max(specs, key=_spec_strength)
    return ex.get(baseline)

def rules_for(baseline: str) -> List[Dict[str, Any]]:
    return [r for r in RULES if expectation(r, baseline)]

def norm_value(v: Optional[str]) -> str:
    if v is None:
        return ""
    return " ".join(str(v).replace("\t", " ").split())

def first_int(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    m = re.match(r"^\s*(-?\d+)", str(v))
    return int(m.group(1)) if m else None

_SAFE_CORE_HANDLERS = (
    "|/usr/lib/systemd/systemd-coredump", "|/lib/systemd/systemd-coredump",
    "|/bin/false", "|/usr/bin/false", "|/usr/share/apport/apport",
)

def eval_core_pattern(value: str) -> Tuple[bool, str]:
    v = value.strip()
    if not v:
        return False, "empty pattern — kernel falls back to 'core' in cwd"
    if v.startswith("|"):
        handler = v[1:].split()[0] if v[1:].split() else ""
        for safe in _SAFE_CORE_HANDLERS:
            if v.startswith(safe):
                return True, "piped to known handler " + handler
        if not handler.startswith("/"):
            return False, "pipe handler is not an absolute path: " + handler
        return False, "pipe to non-standard handler " + handler + " (runs as root on every crash)"
    if not v.startswith("/"):
        return False, "relative pattern — cores land in the crashing process's cwd"
    return True, "absolute path pattern"

def check_spec(spec: str, value: Optional[str]) -> Tuple[bool, str]:
    """Return (passes, explanation) for an observed value against a spec."""
    if value is None:
        return False, "not set"
    v = norm_value(value)
    if spec == "core":
        return eval_core_pattern(v)
    if spec.startswith("in:"):
        allowed = [norm_value(x) for x in spec[3:].split(",")]
        return (v in allowed), "allowed: " + ", ".join(allowed)
    m = re.match(r"^(>=|<=|=)(.*)$", spec)
    if not m:
        return False, "unparseable expectation " + spec
    op, want = m.group(1), m.group(2).strip()
    if op == "=":
        if re.fullmatch(r"-?\d+", want):
            n = first_int(v)
            ok_ = n is not None and n == int(want) and len(v.split()) == 1
            return ok_, "must equal " + want
        return v == norm_value(want), "must equal " + want
    n = first_int(v)
    if n is None:
        return False, "non-numeric value"
    w = int(want)
    if op == ">=":
        return n >= w, "must be >= " + want
    return n <= w, "must be <= " + want

def recommended_value(spec: str, rule: Optional[Dict[str, Any]] = None) -> str:
    if spec == "core":
        return "|/bin/false"
    if spec.startswith("in:"):
        return spec[3:].split(",")[0].strip()
    m = re.match(r"^(>=|<=|=)(.*)$", spec)
    if m:
        return m.group(2).strip()
    return spec

def human_spec(spec: Optional[str]) -> str:
    if not spec:
        return "—"
    if spec == "core":
        return "safe handler"
    if spec.startswith("in:"):
        return "one of " + spec[3:]
    if spec.startswith("="):
        return spec[1:]
    return spec
