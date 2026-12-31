from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from datetime import datetime
from pathlib import Path

from .banner_help import banner
from .colours import C, clear, color, hr, plain, section
from .detect import detect_anomalies
from .forensics import connections, deep_inspect_pid, dump_memory, get_process_tree
from .ids import ids_scan
from .logging_setup import log
from .paths import SECRET_ENV_RE, choose_output_dir, output_path, validate_pid
from .procio import proc_cmdline, proc_cwd, proc_env, proc_exe, proc_exists, proc_start, proc_status, proc_uid_name, read_proc
from .timeline import generate_timeline

def safe_kill_pid(pid):
    if not str(pid).isdigit():
        print(color("  [!] Invalid PID", C.RED))
        return
    pid = str(pid)

    if not proc_exists(pid):
        print(color(f"  [!] PID {pid} does not exist", C.RED))
        return

    if pid in ("1", str(os.getpid())):
        print(color("  [✘] Not this one: it is the init process or OProc itself.", C.RED))
        return
    born = proc_start(pid)

    section(f"SAFE KILL — PID {pid}", C.RED)

    st = proc_status(pid)
    name = st.get("Name", "?")
    exe  = proc_exe(pid)
    cmd  = proc_cmdline(pid)

    print(f"  {color('Process:', C.YELLOW)} {name}")
    print(f"  {color('Exe:', C.YELLOW)}     {exe}")
    print(f"  {color('Cmdline:', C.YELLOW)} {plain(cmd)[:120]}")
    print()
    print(color("  [!] This will TERMINATE the process. Pre-kill forensic dump will be saved.", C.YELLOW))
    confirm = input(color("  Type 'KILL' to confirm: ", C.RED)).strip()

    if confirm != "KILL":
        print(color("  [✘] Aborted.", C.GREEN))
        return

    # Forensic pre-dump
    ts = int(time.time())
    dump_path = output_path(f"predump_{pid}_{ts}.txt")
    try:
        with open(dump_path, 'w', encoding='utf-8', errors='backslashreplace') as f:
            f.write(f"OProc Pre-Kill Forensic Dump\n")
            f.write(f"PID: {pid} | Name: {name}\n")
            f.write(f"Timestamp: {datetime.now()}\n")
            f.write(f"Exe: {exe}\n")
            f.write(f"CWD: {proc_cwd(pid)}\n\n")
            for entry in ['cmdline', 'environ', 'status', 'maps', 'limits']:
                raw = read_proc(pid, entry)
                if raw:
                    f.write(f"\n{'─'*60}\n--- {entry.upper()} ---\n{'─'*60}\n")
                    if entry in ('cmdline', 'environ'):
                        raw = raw.replace('\x00', ' ')
                    f.write(raw + "\n")
            # lsof
            try:
                lsof = subprocess.check_output(["lsof", "-p", pid, "-n", "-P"], text=True, timeout=5, stderr=subprocess.DEVNULL)
                f.write(f"\n{'─'*60}\n--- LSOF ---\n{'─'*60}\n{lsof}\n")
            except:
                pass
        print(color(f"  [✔] Pre-kill dump saved: {dump_path}", C.GREEN))
    except Exception as e:
        print(color(f"  [!] Dump error: {e}", C.YELLOW))

    # Kill
    if proc_start(pid) != born:                 # the number may belong to another process by now
        print(color(f"  [!] PID {pid} ended in the meantime.", C.YELLOW))
        return
    try:
        os.kill(int(pid), signal.SIGTERM)
        time.sleep(2)
        if proc_exists(pid):
            os.kill(int(pid), signal.SIGKILL)
            print(color(f"  [✔] PID {pid} forcefully killed (SIGKILL).", C.GREEN))
        else:
            print(color(f"  [✔] PID {pid} terminated cleanly (SIGTERM).", C.GREEN))
        log(f"Kill | PID={pid} Name={name} by user | Dump={dump_path}")
    except PermissionError:
        print(color("  [✘] Permission denied — need root to kill this PID.", C.RED))
    except ProcessLookupError:
        print(color(f"  [!] PID {pid} already gone.", C.YELLOW))
    except Exception as e:
        print(color(f"  [✘] Kill error: {e}", C.RED))
        log(f"Kill failed | PID={pid} Error={e}", "error")

# ─────────────────────────────────────────────────────────────────────────────
# LIVE WATCH MODE
# ─────────────────────────────────────────────────────────────────────────────
def live_watch(pid):
    pid = validate_pid(pid)
    if not proc_exists(pid):
        print(color(f"  [✘] PID {pid} does not exist.", C.RED))
        return False
    print(color(f"\n  [*] Live watch mode — PID {pid} | Press Ctrl+C to stop\n", C.CYAN))
    try:
        while True:
            if not proc_exists(pid):
                print(color(f"\n  [!] PID {pid} no longer exists.", C.RED))
                break
            clear()
            banner()
            st = proc_status(pid)
            name = st.get("Name","?")
            vmrss = st.get("VmRSS","?")
            threads = st.get("Threads","?")
            try:
                cpu_raw = subprocess.check_output(["ps", "-p", validate_pid(pid), "-o", "%cpu="], text=True, timeout=5).strip()
            except Exception:
                cpu_raw = "0"
            try:
                mem_raw = subprocess.check_output(["ps", "-p", validate_pid(pid), "-o", "%mem="], text=True, timeout=5).strip()
            except Exception:
                mem_raw = "0"
            print(color(f"  Live Watch — PID {pid} ({plain(name)})  |  {datetime.now().strftime('%H:%M:%S')}", C.CYAN, C.BOLD))
            print(hr("─", 60, C.GRAY))
            print(f"  CPU: {color(cpu_raw+'%', C.YELLOW)}   MEM: {color(mem_raw+'%', C.YELLOW)}   RSS: {vmrss}   Threads: {threads}")
            alerts = detect_anomalies(pid, st, name, proc_uid_name(st.get("Uid","0").split()[0]), cpu_raw, mem_raw)
            if alerts:
                print(f"  Alerts: {' '.join(alerts)}")
            conns = connections(pid)
            if conns:
                print(color("\n  Active Connections:", C.BLUE))
                for c in conns[:10]:
                    print(f"    {c['proto']} {c['state']} {c['local']} → {c['remote']}")
            time.sleep(2)
    except KeyboardInterrupt:
        print(color("\n  [!] Watch stopped.", C.YELLOW))
    return True

# ─────────────────────────────────────────────────────────────────────────────
# HTML REPORT RENDERER
# ─────────────────────────────────────────────────────────────────────────────
def batch_mode(pid, export_fmt="json"):
    pid = validate_pid(pid)
    log(f"Batch mode started | PID={pid} Format={export_fmt}")
    banner()
    choose_output_dir()
    if deep_inspect_pid(pid, export_fmt=export_fmt) is None:
        return False
    good = dump_memory(pid)
    ids_scan()
    generate_timeline()
    return good


# ─────────────────────────────────────────────────────────────────────────────
# v2 NEW: ENV SECRETS · NAMESPACES · PID COMPARE · CSV EXPORT · CGROUP
# ─────────────────────────────────────────────────────────────────────────────
def dump_env_secrets(pid, show=True):
    """Read the environment of a process and flag likely secrets."""
    pid = validate_pid(pid)
    section(f"ENVIRONMENT SECRETS — PID {pid}", C.MAGENTA)
    env = proc_env(pid)
    if env is None:
        print(color("  [✘] No such process, or its environment is not readable.", C.RED))
        return None
    found = []
    for k, v in env.items():
        flagged = bool(v) and bool(SECRET_ENV_RE.search(k))
        if show:
            shown = (v[:3] + "…" if len(v) > 12 else "…") if flagged else plain(v[:80]) + ("…" if len(v) > 80 else "")
            print(f"  {color(plain(k), C.CYAN)}={color(shown, C.WHITE)}{color(' [SECRET?]', C.RED) if flagged else ''}")
        found.append({"key": k, "secret_like": flagged, "len": len(v)})
    secrets = sum(f["secret_like"] for f in found)
    print(color(f"\n  [✔] {len(found)} vars, {secrets} secret-like key(s)", C.GREEN))
    out = output_path(f"env_secrets_{pid}_{int(time.time())}.json")
    out.write_text(json.dumps(found, indent=2), encoding="utf-8")
    print(color(f"  [✔] Saved: {out}", C.GREEN))
    return found

def show_namespaces(pid):
    pid = validate_pid(pid)
    if not proc_exists(pid):
        print(color(f"  [✘] PID {pid} does not exist.", C.RED))
        return False
    section(f"NAMESPACES / CGROUP — PID {pid}", C.CYAN)
    ns_dir = Path(f"/proc/{pid}/ns")
    if ns_dir.is_dir():
        for ns in sorted(ns_dir.iterdir()):
            try:
                target = os.readlink(ns)
            except Exception:
                target = "?"
            print(f"  {color(ns.name+':', C.CYAN):<20} {target}")
    cg = Path(f"/proc/{pid}/cgroup")
    if cg.exists():
        print(color("\n  cgroup:", C.YELLOW))
        for line in cg.read_text(errors="ignore").splitlines()[:20]:
            print(f"    {line}")
    status = proc_status(pid)
    for k, v in status.items():
        if k.lower().startswith("ns") or k.lower().startswith("cap") or k.lower() == "seccomp":
            print(f"  {color(k+':', C.CYAN):<20} {v}")
    return True

def compare_pids(pid_a, pid_b):
    pid_a, pid_b = validate_pid(pid_a), validate_pid(pid_b)
    for pid in (pid_a, pid_b):
        if not proc_exists(pid):
            print(color(f"  [✘] PID {pid} does not exist.", C.RED))
            return None
    section(f"PID COMPARE — {pid_a} vs {pid_b}", C.ORANGE)
    def snap(pid):
        st = proc_status(pid)
        return {
            "pid": pid,
            "name": st.get("Name", "?"),
            "ppid": st.get("PPid", "?"),
            "uid": st.get("Uid", "?"),
            "cmdline": proc_cmdline(pid),
            "exe": proc_exe(pid),
            "cwd": proc_cwd(pid),
            "threads": st.get("Threads", "?"),
            "vmrss": st.get("VmRSS", "?"),
        }
    a, b = snap(pid_a), snap(pid_b)
    keys = sorted(set(a) | set(b))
    diff = {}
    for k in keys:
        va, vb = a.get(k), b.get(k)
        mark = color("≠", C.RED) if va != vb else color("=", C.GREEN)
        print(f"  {mark} {color(k, C.CYAN):<12} {plain(va)[:40]:<40} | {plain(vb)[:40]}")
        if va != vb:
            diff[k] = {"a": va, "b": vb}
    out = output_path(f"pid_compare_{pid_a}_{pid_b}_{int(time.time())}.json")
    out.write_text(json.dumps({"a": a, "b": b, "diff": diff}, indent=2))
    print(color(f"\n  [✔] Saved: {out}", C.GREEN))
    return diff

def export_tree_csv():
    section("EXPORT PROCESS TREE → CSV", C.GREEN)
    rows = get_process_tree(export=True) or []
    out = output_path(f"proctree_{int(time.time())}.csv")
    import csv as _csv
    with out.open("w", newline="", encoding="utf-8") as f:
        w = _csv.DictWriter(f, fieldnames=["pid","ppid","user","cpu","mem","stat","comm","alerts"])
        w.writeheader()
        for r in rows:
            w.writerow(r)
    print(color(f"  [✔] CSV: {out}", C.GREEN))
