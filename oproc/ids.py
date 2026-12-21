from __future__ import annotations

import json
import re
import time

from .colours import C, color, section
from .detect import MINER_PATTERNS, NET_TOOLS, SUSPICIOUS_CMDS, WEB_USERS
from .logging_setup import log
from .paths import output_path
from .procio import all_pids, proc_cmdline, proc_exe, proc_status, proc_uid_name, read_proc

IDS_RULES = [
    # (name, check_fn)
    ("Webshell Execution",     lambda p, st, cmd, exe: (
        proc_uid_name(st.get("Uid","?").split()[0]) in WEB_USERS and
        any(s in cmd for s in ["sh", "bash", "python", "perl", "ruby", "php"])
    )),
    ("Deleted Executable",     lambda p, st, cmd, exe: "(deleted)" in exe),
    ("LD_PRELOAD Injection",   lambda p, st, cmd, exe: "LD_PRELOAD" in (
        (read_proc(p, "environ", binary=True) or b"").decode("utf-8","ignore")
    )),
    ("Reverse Shell Pattern",  lambda p, st, cmd, exe: bool(re.search(
        r'/dev/tcp|/dev/udp|nc\s+-e|bash\s+-i', cmd, re.I
    ))),
    ("Crypto Miner",           lambda p, st, cmd, exe: any(
        m in cmd.lower() or m in exe.lower() for m in MINER_PATTERNS
    )),
    ("Anonymous Exec Memory",  lambda p, st, cmd, exe: _has_anon_exec(p)),
    ("ptrace Attached",        lambda p, st, cmd, exe: st.get("TracerPid","0") != "0"),
    ("Hidden Process Name",    lambda p, st, cmd, exe: st.get("Name","").startswith(".")),
    ("Network Tool Running",   lambda p, st, cmd, exe: st.get("Name","") in NET_TOOLS),
    ("Spawned from Cron/Init", lambda p, st, cmd, exe: st.get("PPid","1") in ("1","") and
        st.get("Name","") in SUSPICIOUS_CMDS),
]

def _has_anon_exec(pid):
    maps = read_proc(str(pid), "maps")
    if not maps:
        return False
    for line in maps.splitlines():
        parts = line.split()
        if len(parts) >= 5 and 'x' in parts[1] and len(parts) < 6:
            return True
    return False

def ids_scan():
    section("INTRUSION DETECTION SCAN — ALL PROCESSES", C.RED)
    print()
    hits = []

    pids = all_pids()
    total = len(pids)
    print(color(f"  [*] Scanning {total} processes...\n", C.CYAN))

    for pid in pids:
        st = proc_status(str(pid))
        if not st:
            continue
        cmd = proc_cmdline(str(pid))
        exe = proc_exe(str(pid))
        fired = []

        for rule_name, rule_fn in IDS_RULES:
            try:
                if rule_fn(str(pid), st, cmd, exe):
                    fired.append(rule_name)
            except:
                pass

        if fired:
            name = st.get("Name", "?")
            uid  = st.get("Uid","?").split()[0]
            print(color(f"  ┌─ PID {pid} ({name}) UID={uid}", C.RED, C.BOLD))
            print(f"  │  EXE: {color(exe, C.YELLOW)}")
            print(f"  │  CMD: {color(cmd[:120], C.GRAY)}")
            for rule in fired:
                print(color(f"  │  [!] {rule}", C.RED))
            print(color("  └" + "─" * 60, C.RED))
            print()
            hits.append({"pid": str(pid), "name": name, "exe": exe, "rules": fired})
            log(f"IDS HIT | PID={pid} Name={name} Rules={fired}", "warning")

    if not hits:
        print(color("  [✔] No intrusion indicators found.", C.GREEN))
    else:
        print(color(f"\n  [!] {len(hits)} suspicious process(es) detected!", C.RED, C.BOLD))
        ts = int(time.time())
        out = output_path(f"ids_report_{ts}.json")
        out.write_text(json.dumps(hits, indent=2))
        print(color(f"  [✔] IDS report saved: {out}", C.GREEN))
