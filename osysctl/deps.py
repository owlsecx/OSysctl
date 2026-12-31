

#!/usr/bin/env python3
# ============================================================
#           OSysctl — Kernel sysctl Hardening Auditor
#     Parse | Merge | Live | Drift | Overrides | Baselines
#       CIS | DISA STIG | KSPP | Grade | Remediation | SARIF
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Tolerant sysctl.conf / sysctl.d parser — comments,
#          '-' ignore-failure prefix, '/' or '.' key syntax,
#          glob keys (net.ipv4.conf.*.rp_filter), bad lines
#          recorded instead of crashing
#   [NEW]  systemd-sysctl / procps load-order emulation —
#          /etc > /run > /usr/local/lib > /usr/lib > /lib,
#          lexical drop-in ordering, /dev/null masking,
#          symlink de-duplication, /etc/sysctl.conf last
#   [NEW]  Offline --root support for collected filesystem
#          trees (forensic images, containers, golden images)
#   [NEW]  Live /proc/sys snapshot reader + `sysctl -a` dump
#          import; live-vs-persistent drift detection
#   [NEW]  60+ hardening rules — IPv4, IPv6, memory, ASLR,
#          kernel pointer leaks, BPF, ptrace, userns, fs links,
#          core dumps, TTY line disciplines, io_uring
#   [NEW]  Three baselines: CIS, DISA STIG, KSPP (+ strictest)
#   [NEW]  Duplicate / conflicting / weakening override map
#          across every drop-in, with file:line provenance
#   [NEW]  Per-interface override semantics (AND / OR / MAX)
#          for net.ipv4.conf.<iface>.* keys
#   [NEW]  Config file permission checks (owner / writable)
#   [NEW]  A+…F grade, per-category subscores, CWE + MITRE
#   [NEW]  Remediation drop-in generator with exact lines
#   [NEW]  Export TXT / MD / JSON / CSV / SARIF 2.1.0
#   [NEW]  Snapshot + regression diff, CI gates (--fail-on)
#   [NEW]  --demo self-test with synthetic sysctl.d tree
#   [NEW]  Strictly read-only: never writes to /proc/sys
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
