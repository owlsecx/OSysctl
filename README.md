<h1 align="center">🦉 OSysctl</h1>

<p align="center"><b>Kernel sysctl Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSysctl/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSysctl is an offline, strictly read-only Linux kernel sysctl hardening auditor that parses sysctl.conf and sysctl.d with full load-order emulation. It compares live /proc/sys values against persistent configuration to detect drift, applies 60+ hardening rules benchmarked against CIS, DISA STIG and KSPP, and maps duplicate/conflicting overrides with file:line provenance. It produces an A+ to F grade, a remediation drop-in generator, and HTML/TXT/MD/JSON/CSV/SARIF exports.

---

## ✨ Features

- Tolerant sysctl.conf / sysctl.d parser (ignore-failure prefix, / or . key syntax, glob keys, bad-line capture)
- systemd-sysctl / procps load-order emulation with drop-in precedence, /dev/null masking and symlink dedup
- Live /proc/sys snapshot and sysctl -a import with live-vs-persistent drift detection
- 60+ rules across IPv4/IPv6, memory, ASLR, BPF, ptrace, userns, fs links and core dumps
- CIS, DISA STIG and KSPP baselines, with a duplicate/conflicting override map and file:line provenance
- A+..F grade, remediation drop-in generator, snapshot/regression diff and HTML/TXT/MD/JSON/CSV/SARIF export
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any sysctl setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSysctl.git
cd OSysctl
pip install .          # installs the `OSysctl` command
# or run it without installing:
python3 -m osysctl
```

## 🚀 Usage

```bash
OSysctl                                  # interactive menu
OSysctl --scan --baseline kspp --format sarif -o sysctl.sarif
OSysctl --live --diff --fix
OSysctl --root /mnt/image --fail-on high --matrix
OSysctl --demo
OSysctl --help

# without installing:
python3 -m osysctl --help
OSysctl --root ./image -o report.html            # the file name decides the format
OSysctl --root ./image --accept accepted.json    # known exceptions, see below
OSysctl --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a sysctl configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OSC-NET-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osysctl/`): `audit`, `cli`, `collection`, `config`, `constants`, `demo`, `deps`, `entry_point`, `export`, `finding_model`, `grading`, `interactive`, `listing`, `live`, `menu`, `merge`, `parser`, `remediation`, `render`, `rules`, `save`, `snapshots`, `spinner`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSysctl/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
