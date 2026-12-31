from __future__ import annotations

import json
import time

from .colours import C, color, plain, section
from .detect import findings
from .html_report import render_scan_report
from .logging_setup import log
from .paths import output_path
from .procio import all_pids, proc_cmdline, proc_exe, proc_status, proc_uid_name, read_proc


def scan_processes():
    """(hits, processes looked at, processes whose memory map may not be read)"""
    hits, seen, closed = [], 0, 0
    for pid in all_pids():
        st = proc_status(str(pid))
        if not st:
            continue
        seen += 1
        if st.get("VmSize") and read_proc(str(pid), "maps") is None:
            closed += 1
        user = proc_uid_name(st.get("Uid", "?").split()[0])
        found = findings(pid, st, user)
        if found:
            hits.append({"pid": str(pid), "name": st.get("Name", "?"), "user": user, "exe": proc_exe(str(pid)), "cmd": proc_cmdline(str(pid)),
                         "level": "ALERT" if any(level == "ALERT" for level, _r, _d in found) else "NOTE",
                         "rules": [{"level": level, "rule": rule, "detail": detail} for level, rule, detail in found]})
    hits.sort(key=lambda h: h["level"])
    return hits, seen, closed


def ids_scan():
    """Scan every process; returns the number of processes with an ALERT."""
    section("INTRUSION DETECTION SCAN — ALL PROCESSES", C.RED)
    print()
    hits, seen, closed = scan_processes()
    print(color(f"  [*] {seen} processes looked at.\n", C.CYAN))
    if closed:
        print(color(f"  [!] {closed} processes could not be read completely — run as root.\n", C.YELLOW))
    for h in hits:
        clr = C.RED if h["level"] == "ALERT" else C.YELLOW
        print(color(f"  ┌─ {h['level']}  PID {h['pid']} ({plain(h['name'])}) user={h['user']}", clr, C.BOLD))
        print(f"  │  EXE: {color(plain(h['exe']), C.YELLOW)}")
        print(f"  │  CMD: {color(plain(h['cmd'])[:120], C.GRAY)}")
        for rule in h["rules"]:
            print(color(f"  │  [{'!' if rule['level'] == 'ALERT' else 'i'}] {rule['rule']} — {plain(rule['detail'])}", C.RED if rule["level"] == "ALERT" else C.GRAY))
        print(color("  └" + "─" * 60, clr))
        print()
        log(f"IDS {h['level']} | PID={h['pid']} Name={plain(h['name'])} Rules={[x['rule'] for x in h['rules']]}", "warning")
    alerts = sum(h["level"] == "ALERT" for h in hits)
    if alerts:
        print(color(f"  [!] {alerts} process(es) with an ALERT, {len(hits) - alerts} with notes only.", C.RED, C.BOLD))
    else:
        print(color(f"  [✔] No alerts. {len(hits)} process(es) with notes.", C.GREEN))
    ts = int(time.time())
    out = output_path(f"ids_report_{ts}.json")
    out.write_text(json.dumps({"processes": seen, "not_readable": closed, "hits": hits}, indent=2), encoding="utf-8")
    page = output_path(f"ids_report_{ts}.html")
    page.write_text(render_scan_report(hits, seen, closed), encoding="utf-8", errors="replace")
    print(color(f"  [✔] Reports saved: {out}, {page.name}", C.GREEN))
    return alerts
