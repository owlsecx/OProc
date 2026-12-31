from __future__ import annotations

import os
import re

from .colours import C, color
from .procio import memory_regions, proc_cmdline, proc_env, proc_exe, proc_status, shell_on_socket

SHELLS         = {"bash", "sh", "dash", "zsh", "ksh", "ash", "tcsh", "csh", "fish"}
INTERPRETERS   = {"python", "python3", "perl", "ruby", "php", "lua", "tclsh"}
WEB_USERS      = {"www-data", "nginx", "apache", "apache2", "httpd", "lighttpd"}
WEB_SERVERS    = re.compile(r"^(?:apache2|httpd|nginx|lighttpd|php-fpm|php-cgi|caddy|tomcat|gunicorn|uwsgi)")
MINER_PATTERNS = re.compile(r"xmrig|minerd|cpuminer|bfgminer|cgminer|ethminer|nicehash|cryptonight|stratum\+(?:tcp|ssl)://", re.I)
NET_TOOLS      = {"nc", "ncat", "socat", "telnet", "netcat", "nc.openbsd", "nc.traditional"}
SUSPICIOUS_ENV_VARS = {"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"}
REVERSE_SHELL  = re.compile(r"/dev/(?:tcp|udp)/|(?<![\w-])(?:nc|ncat|netcat)(?:\.\w+)?\s(?:.*\s)?-\w*[ec]\b|(?<![\w-])socat\s.*\bexec:", re.I)


def base_name(comm):
    """python3.11 -> python3"""
    return re.sub(r"(?<=\d)\.\d+$", "", comm)


def deleted_program(exe):
    """"fileless", "deleted", "replaced" (an update wrote a new file) or ""."""
    if not exe.endswith(" (deleted)"):
        return ""
    path = exe[:-len(" (deleted)")]
    if path.startswith("/memfd:"):
        return "fileless"
    return "replaced" if os.path.exists(path) else "deleted"


def findings(pid, status=None, user=""):
    """[(level, rule, detail)] for one process. ALERT: hardly ever seen on a clean
    machine; NOTE: known from ordinary programs as well."""
    pid = str(pid)
    st = status if status is not None else proc_status(pid)
    if not st:
        return []
    out = []
    comm, exe, cmd = st.get("Name", ""), proc_exe(pid), proc_cmdline(pid)
    name = base_name(comm)
    env = proc_env(pid) or {}
    parent = proc_status(st.get("PPid", "0")).get("Name", "")

    if (name in SHELLS or name in NET_TOOLS) and (WEB_SERVERS.match(parent) or user in WEB_USERS):
        out.append(("ALERT", "Webshell Execution", f"{comm} started by {parent or user}"))
    if (name in SHELLS or name in INTERPRETERS) and shell_on_socket(pid):
        out.append(("ALERT", "Reverse Shell", "its input or output is a network socket"))
    if REVERSE_SHELL.search(cmd):
        out.append(("ALERT", "Reverse Shell Pattern", "in the command line"))
    if MINER_PATTERNS.search(cmd) or MINER_PATTERNS.search(exe):
        out.append(("ALERT", "Crypto Miner", "name or pool address of a known miner"))
    gone = deleted_program(exe)
    if gone == "fileless":
        out.append(("ALERT", "Fileless Program", "runs from memory, there never was a file"))
    elif gone == "deleted":
        out.append(("ALERT", "Deleted Executable", exe))
    elif gone == "replaced":
        out.append(("NOTE", "Replaced Executable", "an update wrote a new file, the old program still runs"))
    if comm.startswith("."):
        out.append(("ALERT", "Hidden Process Name", comm))
    for var in sorted(SUSPICIOUS_ENV_VARS & {k for k, v in env.items() if v.strip()}):
        out.append(("ALERT", f"{var} Injection", env[var]))
    if st.get("TracerPid", "0") not in ("0", ""):
        out.append(("NOTE", "ptrace Attached", f"by PID {st['TracerPid']}"))
    if name in NET_TOOLS:
        out.append(("NOTE", "Network Tool Running", comm))
    areas = sum(1 for _s, _e, perms, label in memory_regions(pid) if "w" in perms and "x" in perms and not label)
    if areas:
        out.append(("NOTE", "Anonymous Exec Memory", f"{areas} region(s) writable and executable: JIT compiler or injected code"))
    return out


def detect_anomalies(pid, status, comm, user, cpu, mem):
    """Coloured marks for the process list."""
    marks = {"Webshell Execution": "[WEBSHELL?]", "Reverse Shell": "[REVERSE SHELL?]", "Reverse Shell Pattern": "[REVERSE SHELL?]",
             "Crypto Miner": "[CRYPTO MINER?]", "Fileless Program": "[FILELESS]", "Deleted Executable": "[DELETED EXE]",
             "Replaced Executable": "[UPDATED EXE]", "Hidden Process Name": "[HIDDEN]", "ptrace Attached": "[PTRACE]",
             "Network Tool Running": "[NET TOOL]", "Anonymous Exec Memory": "[RWX MEMORY]"}
    alerts = []
    for level, rule, _detail in findings(pid, status, user):
        mark = marks.get(rule, f"[SUSPICIOUS ENV:{rule.split()[0]}]")
        alerts.append(color(mark, C.RED, C.BOLD) if level == "ALERT" else color(mark, C.MAGENTA))
    for value, limit, mark in ((cpu, 80, "[HIGH CPU]"), (mem, 50, "[HIGH MEM]")):
        try:
            if float(value) > limit:
                alerts.append(color(mark, C.YELLOW, C.BOLD))
        except ValueError:
            pass
    return list(dict.fromkeys(alerts))
