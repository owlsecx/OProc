from __future__ import annotations

from .colours import C, color
from .procio import proc_cmdline, proc_exe, read_proc

SUSPICIOUS_CMDS    = {"nc", "ncat", "socat", "telnet", "netcat", "bash", "sh", "dash",
                       "python", "python3", "perl", "ruby", "php", "lua", "tclsh"}
WEB_USERS          = {"www-data", "nginx", "apache", "apache2", "httpd", "lighttpd"}
MINER_PATTERNS     = {"xmrig", "minerd", "cpuminer", "bfgminer", "cgminer", "ethminer",
                       "nicehash", "cryptonight", "stratum+tcp"}
NET_TOOLS          = {"nc", "ncat", "socat", "telnet", "netcat"}
SUSPICIOUS_ENV_VARS= {"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"}

def detect_anomalies(pid, status, comm, user, cpu, mem):
    alerts = []
    exe = proc_exe(pid)
    cmdline = proc_cmdline(pid)
    env_raw = read_proc(pid, "environ", binary=True) or b""
    env_str = env_raw.replace(b'\x00', b'\n').decode("utf-8", "ignore")

    # Webshell
    if user in WEB_USERS and comm in SUSPICIOUS_CMDS:
        alerts.append(color("[WEBSHELL?]", C.BG_RED, C.WHITE, C.BOLD))

    # High CPU
    try:
        if float(cpu) > 80:
            alerts.append(color("[HIGH CPU]", C.YELLOW, C.BOLD))
    except:
        pass

    # High Mem
    try:
        if float(mem) > 50:
            alerts.append(color("[HIGH MEM]", C.YELLOW))
    except:
        pass

    # Net tool
    if comm in NET_TOOLS:
        alerts.append(color("[NET TOOL]", C.MAGENTA))

    # Deleted exe
    if "(deleted)" in exe:
        alerts.append(color("[DELETED EXE]", C.RED, C.BOLD))

    # Hidden process
    if comm.startswith(".") or "\x00" in comm:
        alerts.append(color("[HIDDEN]", C.RED))

    # Suspicious env
    for var in SUSPICIOUS_ENV_VARS:
        if var in env_str:
            alerts.append(color(f"[SUSPICIOUS ENV:{var}]", C.ORANGE))
            break

    # Miner patterns
    for pattern in MINER_PATTERNS:
        if pattern in cmdline.lower() or pattern in exe.lower():
            alerts.append(color("[CRYPTO MINER?]", C.RED, C.BOLD))
            break

    # TracerPid (being ptraced)
    tracer = status.get("TracerPid", "0")
    if tracer and tracer != "0":
        alerts.append(color(f"[PTRACE by {tracer}]", C.MAGENTA))

    return alerts
