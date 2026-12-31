from __future__ import annotations

import json
import platform
import time
from datetime import datetime

from .colours import C, color, section
from .forensics import connections
from .html_report import render_timeline
from .identity import __version__
from .ids import scan_processes
from .logging_setup import log
from .paths import output_path
from .procio import all_pids, proc_cmdline, proc_exe, proc_start, proc_status, proc_uid_name

def generate_timeline():
    section("FORENSIC TIMELINE REPORT", C.MAGENTA)
    print(color("  [*] Collecting system-wide forensic snapshot...", C.CYAN))

    processes = []
    for pid in map(str, all_pids()):
        st = proc_status(pid)
        if not st:
            continue
        start = proc_start(pid)
        processes.append({
            "started": datetime.fromtimestamp(start).strftime("%Y-%m-%d %H:%M:%S") if start else "?",
            "pid": pid, "ppid": st.get("PPid", "?"), "user": proc_uid_name(st.get("Uid", "?").split()[0]),
            "name": st.get("Name", "?"), "exe": proc_exe(pid), "cmd": proc_cmdline(pid), "_t": start,
        })
    processes.sort(key=lambda p: p.pop("_t"))
    hits, _seen, closed = scan_processes()
    timeline = {
        "generated": datetime.now().isoformat(),
        "tool":      f"OProc {__version__}",
        "hostname":  platform.node(),
        "kernel":    platform.release(),
        "not_readable": closed,
        "processes": processes,
        "network":   connections() or [],
        "ids_hits":  hits,
    }

    ts_int = int(time.time())
    json_out = output_path(f"timeline_{ts_int}.json")
    json_out.write_text(json.dumps(timeline, indent=2, default=str), encoding="utf-8")
    print(color(f"  [✔] JSON timeline saved: {json_out}", C.GREEN))

    html_out = output_path(f"timeline_{ts_int}.html")
    html_out.write_text(render_timeline(timeline), encoding="utf-8", errors="replace")
    print(color(f"  [✔] HTML timeline saved: {html_out}", C.GREEN))
    log(f"Timeline generated | Procs={len(processes)} IDS={len(hits)}")
