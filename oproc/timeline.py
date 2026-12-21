from __future__ import annotations

import json
import platform
import subprocess
import time
from datetime import datetime

from .colours import C, color, section
from .html_report import render_html_report
from .ids import IDS_RULES
from .logging_setup import log
from .paths import output_path
from .procio import all_pids, proc_cmdline, proc_exe, proc_status

def generate_timeline():
    section("FORENSIC TIMELINE REPORT", C.MAGENTA)
    print(color("  [*] Collecting system-wide forensic snapshot...", C.CYAN))

    ts = datetime.now()
    timeline = {
        "generated": ts.isoformat(),
        "hostname":  platform.node(),
        "kernel":    platform.release(),
        "processes": [],
        "network":   "",
        "ids_hits":  [],
    }

    # Processes
    pids = all_pids()
    for pid in pids[:200]:
        st = proc_status(str(pid))
        if not st:
            continue
        name = st.get("Name", "?")
        uid  = st.get("Uid", "?").split()[0]
        ppid = st.get("PPid", "?")
        cmd  = proc_cmdline(str(pid))
        exe  = proc_exe(str(pid))
        timeline["processes"].append({
            "pid": str(pid), "name": name, "uid": uid,
            "ppid": ppid, "cmd": cmd[:200], "exe": exe
        })

    # Network
    try:
        timeline["network"] = subprocess.check_output(
            ["ss", "-tupn"], text=True, timeout=5, stderr=subprocess.DEVNULL
        )
    except:
        pass

    # IDS (quick pass)
    for pid in pids:
        st = proc_status(str(pid))
        if not st: continue
        cmd = proc_cmdline(str(pid))
        exe = proc_exe(str(pid))
        for rule_name, rule_fn in IDS_RULES:
            try:
                if rule_fn(str(pid), st, cmd, exe):
                    timeline["ids_hits"].append({"pid": str(pid), "rule": rule_name})
                    break
            except:
                pass

    # Save
    ts_int = int(time.time())
    json_out = output_path(f"timeline_{ts_int}.json")
    json_out.write_text(json.dumps(timeline, indent=2, default=str))
    print(color(f"  [✔] JSON timeline saved: {json_out}", C.GREEN))

    html_out = output_path(f"timeline_{ts_int}.html")
    html_out.write_text(render_html_report("OProc Forensic Timeline", timeline))
    print(color(f"  [✔] HTML timeline saved: {html_out}", C.GREEN))
    log(f"Timeline generated | Procs={len(timeline['processes'])} IDS={len(timeline['ids_hits'])}")
