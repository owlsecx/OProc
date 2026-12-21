from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .colours import C, color, hr, section
from .detect import SUSPICIOUS_ENV_VARS, detect_anomalies
from .html_report import render_html_report
from .logging_setup import log, logger
from .paths import output_path, validate_pid
from .procio import all_pids, proc_cmdline, proc_cwd, proc_exe, proc_exists, proc_status, proc_uid_name, read_proc

def get_process_tree(export=False):
    section("PROCESS TREE — BEHAVIORAL ANOMALY ANALYSIS", C.YELLOW)
    print()
    header = (
        color(f"  {'PID':<7}", C.CYAN) +
        color(f"{'PPID':<7}", C.CYAN) +
        color(f"{'USER':<12}", C.CYAN) +
        color(f"{'CPU%':<6}", C.CYAN) +
        color(f"{'MEM%':<6}", C.CYAN) +
        color(f"{'STAT':<6}", C.CYAN) +
        color(f"{'COMMAND':<22}", C.CYAN) +
        color("ALERTS", C.RED)
    )
    print(header)
    print(hr("─", 90, C.GRAY))

    results = []
    try:
        cmd = ["ps", "-eo", "pid,ppid,user,%cpu,%mem,stat,comm", "--no-headers", "--sort=-%cpu"]
        output = subprocess.check_output(cmd, text=True, timeout=10)

        for line in output.strip().splitlines():
            parts = line.split()
            if len(parts) < 7:
                continue
            pid, ppid, user, cpu, mem, stat, comm = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]

            st = proc_status(pid)
            alerts = detect_anomalies(pid, st, comm, user, cpu, mem)
            alert_str = " ".join(alerts)

            cpu_color = C.RED if float(cpu) > 50 else (C.YELLOW if float(cpu) > 20 else C.GREEN)
            mem_color  = C.RED if float(mem) > 30 else C.WHITE

            row = (
                f"  {color(pid, C.WHITE):<14}"
                f"{color(ppid, C.GRAY):<14}"
                f"{color(user, C.BLUE):<19}"
                f"{color(cpu+'%', cpu_color):<13}"
                f"{color(mem+'%', mem_color):<13}"
                f"{color(stat, C.GRAY):<13}"
                f"{color(comm, C.GREEN):<29}"
                f"{alert_str}"
            )
            print(row)

            log_alert = " ".join(re.sub(r'\033\[[0-9;]*m', '', a) for a in alerts)
            log(f"Tree | PID={pid} PPID={ppid} User={user} CPU={cpu} MEM={mem} Cmd={comm} Alerts={log_alert}")

            if export:
                results.append({
                    "pid": pid, "ppid": ppid, "user": user,
                    "cpu": cpu, "mem": mem, "stat": stat,
                    "comm": comm, "alerts": log_alert
                })

    except subprocess.TimeoutExpired:
        print(color("  [!] ps command timed out.", C.RED))
    except Exception as e:
        print(color(f"  [✘] Process tree error: {e}", C.RED))

    print(hr("─", 90, C.GRAY))

    if export and results:
        ts = int(time.time())
        out = output_path(f"proctree_{ts}.json")
        out.write_text(json.dumps(results, indent=2))
        print(color(f"\n  [✔] Tree exported: {out}", C.GREEN))

    return results

# ─────────────────────────────────────────────────────────────────────────────
# 2. DEEP INSPECT PID
# ─────────────────────────────────────────────────────────────────────────────
def deep_inspect_pid(pid, export_fmt=None):
    if not str(pid).isdigit():
        print(color("  [!] Invalid PID", C.RED))
        return
    pid = str(pid)

    if not proc_exists(pid):
        print(color(f"  [!] PID {pid} does not exist.", C.RED))
        return

    section(f"DEEP FORENSIC INSPECTION — PID {pid}", C.CYAN)
    report = {"pid": pid, "timestamp": datetime.now().isoformat(), "sections": {}}

    # ── Basic Info ──────────────────────────────────────────────────────────
    st = proc_status(pid)
    exe  = proc_exe(pid)
    cwd  = proc_cwd(pid)
    cmd  = proc_cmdline(pid)
    name = st.get("Name", "?")
    uid  = st.get("Uid", "?").split()[0]
    gid  = st.get("Gid", "?").split()[0]
    ppid = st.get("PPid", "?")
    vmrss= st.get("VmRSS", "?")
    threads= st.get("Threads", "?")
    tracer = st.get("TracerPid", "0")

    print(color("\n  ─── BASIC INFORMATION ───────────────────────────────────────────", C.CYAN))
    rows = [
        ("Name",      name),
        ("PID",       pid),
        ("PPID",      ppid),
        ("UID/GID",   f"{uid} ({proc_uid_name(uid)}) / {gid}"),
        ("Executable",exe),
        ("CWD",       cwd),
        ("Threads",   threads),
        ("VmRSS",     vmrss),
        ("TracerPid", tracer + (color(" ← BEING TRACED!", C.RED, C.BOLD) if tracer != "0" else "")),
        ("Cmdline",   cmd[:200] + ("..." if len(cmd) > 200 else "")),
    ]
    for k, v in rows:
        print(f"  {color(k+':', C.YELLOW):<25} {v}")

    report["sections"]["basic"] = {k: v for k, v in rows}
    log(f"Inspect | PID={pid} Name={name} EXE={exe} UID={uid}")

    # ── Parent & Children ───────────────────────────────────────────────────
    print(color("\n  ─── PROCESS FAMILY ──────────────────────────────────────────────", C.CYAN))
    try:
        pid = validate_pid(pid)
        ppid_s = validate_pid(ppid) if str(ppid).strip().isdigit() else "0"
        try:
            children = subprocess.check_output(["pgrep", "-P", pid], text=True, timeout=5).strip()
        except Exception:
            children = ""
        try:
            siblings = subprocess.check_output(["pgrep", "-P", ppid_s], text=True, timeout=5).strip()
        except Exception:
            siblings = ""
        print(f"  {color('Parent PID:', C.YELLOW):<25} {ppid}")
        print(f"  {color('Children:', C.YELLOW):<25} {children.replace(chr(10), ', ') or 'None'}")
        print(f"  {color('Siblings:', C.YELLOW):<25} {siblings.replace(chr(10), ', ') or 'None'}")
    except Exception as e:
        print(color(f"  [!] Family map error: {e}", C.RED))

    # ── Anomaly Detection ───────────────────────────────────────────────────
    print(color("\n  ─── ANOMALY DETECTION ───────────────────────────────────────────", C.CYAN))
    try:
        cpu_raw = subprocess.check_output(["ps", "-p", validate_pid(pid), "-o", "%cpu="], text=True, timeout=5).strip() or "0"
    except Exception:
        cpu_raw = "0"
    try:
        mem_raw = subprocess.check_output(["ps", "-p", validate_pid(pid), "-o", "%mem="], text=True, timeout=5).strip() or "0"
    except Exception:
        mem_raw = "0"
    alerts = detect_anomalies(pid, st, name, proc_uid_name(uid), cpu_raw, mem_raw)
    if alerts:
        for a in alerts:
            print(f"  {a}")
    else:
        print(color("  No behavioral anomalies detected.", C.GREEN))

    report["sections"]["alerts"] = [re.sub(r'\033\[[0-9;]*m', '', a) for a in alerts]

    # ── Open Files & Sockets (lsof) ─────────────────────────────────────────
    print(color("\n  ─── OPEN FILES & NETWORK SOCKETS ────────────────────────────────", C.CYAN))
    try:
        lsof_out = subprocess.check_output(
            ["lsof", "-p", pid, "-n", "-P"],
            text=True, timeout=8, stderr=subprocess.DEVNULL
        )
        lines = lsof_out.strip().splitlines()
        print(color(f"  {lines[0]}", C.GRAY))  # header
        for line in lines[1:]:
            if "IPv" in line or "TCP" in line or "UDP" in line:
                print(color(f"  {line}", C.MAGENTA))
            elif "REG" in line or "DIR" in line:
                print(f"  {line}")
            else:
                print(color(f"  {line}", C.DIM))
        report["sections"]["lsof"] = lsof_out
    except subprocess.TimeoutExpired:
        print(color("  [!] lsof timed out", C.YELLOW))
    except FileNotFoundError:
        print(color("  [!] lsof not installed", C.YELLOW))
    except Exception as e:
        print(color(f"  [!] lsof error: {e}", C.YELLOW))

    # ── File Descriptor Map ─────────────────────────────────────────────────
    print(color("\n  ─── FILE DESCRIPTOR MAP ─────────────────────────────────────────", C.CYAN))
    fd_dir = Path(f"/proc/{pid}/fd")
    fd_info = {}
    try:
        for fd in sorted(fd_dir.iterdir(), key=lambda x: int(x.name) if x.name.isdigit() else 999):
            try:
                target = os.readlink(str(fd))
                fd_info[fd.name] = target
                fd_color = C.MAGENTA if "socket" in target else (C.YELLOW if "pipe" in target else C.WHITE)
                print(f"  {color('fd'+fd.name+':', C.CYAN):<12} {color(target, fd_color)}")
            except:
                pass
    except PermissionError:
        print(color("  [!] Permission denied for fd map", C.YELLOW))

    report["sections"]["fd_map"] = fd_info

    # ── Environment Variables ───────────────────────────────────────────────
    print(color("\n  ─── ENVIRONMENT VARIABLES ───────────────────────────────────────", C.CYAN))
    env_raw = read_proc(pid, "environ", binary=True)
    env_vars = {}
    if env_raw:
        for pair in env_raw.split(b'\x00'):
            if b'=' in pair:
                k, v = pair.split(b'=', 1)
                k = k.decode("utf-8", "ignore")
                v = v.decode("utf-8", "ignore")
                env_vars[k] = v
                highlight = C.RED if k in SUSPICIOUS_ENV_VARS else C.DIM
                print(f"  {color(k, highlight)}={v[:100]}")
    else:
        print(color("  (empty or not readable)", C.GRAY))

    report["sections"]["env"] = env_vars

    # ── Memory Maps ────────────────────────────────────────────────────────
    print(color("\n  ─── MEMORY MAP SUMMARY ──────────────────────────────────────────", C.CYAN))
    maps_raw = read_proc(pid, "maps")
    map_summary = defaultdict(int)
    anon_exec_count = 0
    if maps_raw:
        for line in maps_raw.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            perms = parts[1]
            name  = parts[5] if len(parts) > 5 else "[anon]"
            key   = name.split("/")[-1] if "/" in name else name
            map_summary[key] += 1
            if "x" in perms and not name:
                anon_exec_count += 1

        for lib, count in sorted(map_summary.items(), key=lambda x: -x[1])[:20]:
            print(f"  {color(str(count)+'x', C.YELLOW):<8} {lib}")

        if anon_exec_count > 0:
            print(color(f"\n  [!] WARNING: {anon_exec_count} anonymous EXECUTABLE memory regions found! (shellcode?)", C.RED, C.BOLD))
    else:
        print(color("  [!] Cannot read memory maps", C.YELLOW))

    report["sections"]["maps_summary"] = dict(map_summary)

    # ── Memory Strings ──────────────────────────────────────────────────────
    print(color("\n  ─── MEMORY STRING SCAN (stack + heap) ───────────────────────────", C.CYAN))
    string_results = scan_memory_strings(pid, limit=40, show=True)
    report["sections"]["memory_strings"] = string_results

    # ── Binary Hash ────────────────────────────────────────────────────────
    print(color("\n  ─── BINARY INTEGRITY ────────────────────────────────────────────", C.CYAN))
    hashes = hash_binary(pid, show=True)
    report["sections"]["hashes"] = hashes

    # ── Export ──────────────────────────────────────────────────────────────
    ts = int(time.time())
    if export_fmt in ("json", "both"):
        out = output_path(f"inspect_{pid}_{ts}.json")
        out.write_text(json.dumps(report, indent=2, default=str))
        print(color(f"\n  [✔] JSON report saved: {out}", C.GREEN))

    if export_fmt in ("html", "both"):
        out = output_path(f"inspect_{pid}_{ts}.html")
        out.write_text(render_html_report(f"OProc Inspection — PID {pid}", report))
        print(color(f"\n  [✔] HTML report saved: {out}", C.GREEN))

    log(f"Deep inspect complete | PID={pid}")
    return report

# ─────────────────────────────────────────────────────────────────────────────
# MEMORY STRING SCANNER
# ─────────────────────────────────────────────────────────────────────────────
def scan_memory_strings(pid, limit=60, show=True):
    results = []
    pid = str(pid)

    INTERESTING = re.compile(
        r'(https?://|/bin/|/etc/|/tmp/|passwd|shadow|exec|LD_PRELOAD|'
        r'\.php|\.sh|curl|wget|base64|/dev/tcp|bash|python|perl|ruby)',
        re.IGNORECASE
    )

    try:
        maps_raw = read_proc(pid, "maps")
        if not maps_raw:
            if show: print(color("  [!] Cannot read maps", C.YELLOW))
            return results

        mem_path = f"/proc/{pid}/mem"
        with open(mem_path, 'rb') as mem_f:
            for line in maps_raw.splitlines():
                parts = line.split()
                if len(parts) < 2:
                    continue
                perms = parts[1]
                name  = parts[5] if len(parts) > 5 else ""

                if 'r' not in perms:
                    continue
                if name and not any(k in name for k in ["stack", "heap", "anon"]):
                    if name.startswith("/"):
                        continue  # skip mapped libs for speed

                addr_range = parts[0]
                start, end = [int(x, 16) for x in addr_range.split('-')]
                size = end - start

                if size > 1024 * 1024 * 20:  # skip > 20MB regions
                    continue

                try:
                    mem_f.seek(start)
                    chunk = mem_f.read(size)
                except (OSError, OverflowError):
                    continue

                strings = re.findall(rb'[ -~]{7,}', chunk)
                for s in strings:
                    decoded = s.decode('ascii', 'ignore')
                    entry = {"string": decoded[:200], "region": name or "[anon]", "interesting": bool(INTERESTING.search(decoded))}
                    results.append(entry)
                    if show and len(results) <= limit:
                        c = C.RED if entry["interesting"] else C.DIM
                        marker = color(" ◄ INTERESTING", C.RED) if entry["interesting"] else ""
                        print(f"  {color(decoded[:100], c)}{marker}")

                    if len(results) >= limit * 3:
                        break

    except PermissionError:
        if show: print(color("  [!] Permission denied for /proc/mem (need root)", C.YELLOW))
    except Exception as e:
        if show: print(color(f"  [!] String scan error: {e}", C.YELLOW))

    if show and len(results) > limit:
        print(color(f"\n  ... {len(results) - limit} more strings omitted", C.GRAY))

    return results

# ─────────────────────────────────────────────────────────────────────────────
# 3. MEMORY DUMP
# ─────────────────────────────────────────────────────────────────────────────
def dump_memory(pid):
    if not str(pid).isdigit():
        print(color("  [!] Invalid PID", C.RED))
        return
    pid = str(pid)

    if not proc_exists(pid):
        print(color(f"  [!] PID {pid} not found", C.RED))
        return

    section(f"MEMORY DUMP — PID {pid}", C.MAGENTA)

    ts = int(time.time())
    dump_file = output_path(f"memdump_{pid}_{ts}.gz")
    total_written = 0
    regions_dumped = 0

    print(color(f"  [*] Output: {dump_file}", C.CYAN))
    print(color("  [*] Reading memory regions...\n", C.CYAN))

    try:
        maps_raw = read_proc(pid, "maps")
        if not maps_raw:
            print(color("  [!] Cannot read memory maps", C.RED))
            return

        mem_path = f"/proc/{pid}/mem"
        readable_regions = []
        for line in maps_raw.splitlines():
            parts = line.split()
            if len(parts) < 2: continue
            if 'r' in parts[1]:
                start, end = [int(x, 16) for x in parts[0].split('-')]
                readable_regions.append((start, end, parts[1], parts[5] if len(parts) > 5 else "[anon]"))

        with gzip.open(str(dump_file), 'wb') as gz:
            with open(mem_path, 'rb') as mem_f:
                for i, (start, end, perms, name) in enumerate(readable_regions):
                    size = end - start
                    if size > 1024 * 1024 * 50:  # skip > 50MB
                        print(color(f"  [skip] Region {hex(start)}-{hex(end)} ({size//1024}KB) too large", C.GRAY))
                        continue
                    try:
                        mem_f.seek(start)
                        data = mem_f.read(size)
                        header = f"\n=== REGION {i}: {hex(start)}-{hex(end)} perms={perms} name={name} ===\n".encode()
                        gz.write(header)
                        gz.write(data)
                        total_written += len(data)
                        regions_dumped += 1
                        sys.stdout.write(color(f"  [+] {hex(start)}-{hex(end)} ({len(data)//1024}KB) {name}\n", C.GREEN))
                        sys.stdout.flush()
                    except (OSError, OverflowError):
                        continue

        print()
        print(color(f"  [✔] Dump complete!", C.GREEN, C.BOLD))
        print(f"  {color('Regions dumped:', C.YELLOW)} {regions_dumped}")
        print(f"  {color('Total size:', C.YELLOW)} {total_written // 1024} KB")
        print(f"  {color('Saved to:', C.YELLOW)} {dump_file}")
        log(f"Memory dump | PID={pid} Regions={regions_dumped} Bytes={total_written} File={dump_file}")

    except PermissionError:
        print(color("  [✘] Permission denied — root required", C.RED))
    except Exception as e:
        print(color(f"  [✘] Dump failed: {e}", C.RED))
        logger.error(f"Dump PID={pid} failed: {e}")

# ─────────────────────────────────────────────────────────────────────────────
# 4. NETWORK MAP
# ─────────────────────────────────────────────────────────────────────────────
def network_map(pid=None):
    section("LIVE NETWORK CONNECTION MAP", C.BLUE)
    print()
    header = (
        color(f"  {'PID':<8}", C.CYAN) +
        color(f"{'PROCESS':<18}", C.CYAN) +
        color(f"{'PROTO':<8}", C.CYAN) +
        color(f"{'LOCAL':<25}", C.CYAN) +
        color(f"{'REMOTE':<25}", C.CYAN) +
        color("STATE", C.CYAN)
    )
    print(header)
    print(hr("─", 100, C.GRAY))

    try:
        cmd = ["ss", "-tupn"]
        if pid:
            cmd += ["-p"]
        out = subprocess.check_output(cmd, text=True, timeout=8, stderr=subprocess.DEVNULL)
        for line in out.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            proto  = parts[0]
            state  = parts[1]
            local  = parts[4]
            remote = parts[5] if len(parts) > 5 else "-"
            proc   = line.split("pid=")[-1].split(",")[0] if "pid=" in line else "-"
            pname  = line.split("comm=")[-1].split(",")[0].strip('"') if "comm=" in line else "-"

            if pid and str(pid) not in proc:
                continue

            s_color = C.GREEN if state == "ESTAB" else (C.YELLOW if state == "LISTEN" else C.GRAY)
            r_color = C.RED if not remote.startswith(("127.", "0.0.0", "-")) else C.GRAY

            print(
                f"  {color(proc, C.WHITE):<15}"
                f"{color(pname, C.GREEN):<25}"
                f"{color(proto, C.BLUE):<14}"
                f"{color(local, C.CYAN):<32}"
                f"{color(remote, r_color):<32}"
                f"{color(state, s_color)}"
            )
    except FileNotFoundError:
        print(color("  [!] ss not found, trying netstat...", C.YELLOW))
        try:
            out = subprocess.check_output(["netstat", "-tupn"], text=True, timeout=8, stderr=subprocess.DEVNULL)
            print(out[:3000])
        except:
            print(color("  [!] Neither ss nor netstat available", C.RED))
    except Exception as e:
        print(color(f"  [✘] Network map error: {e}", C.RED))

# ─────────────────────────────────────────────────────────────────────────────
# 5. FILE DESCRIPTOR MAP
# ─────────────────────────────────────────────────────────────────────────────
def fd_map_all():
    section("OPEN FILE DESCRIPTOR MAP — ALL PROCESSES", C.CYAN)
    pid_input = input(color("  Enter PID (or ENTER for all top 20 by fd count): ", C.YELLOW)).strip()

    if pid_input.isdigit():
        pids = [pid_input]
    else:
        pids = []
        all_p = all_pids()
        fd_counts = []
        for p in all_p:
            try:
                count = len(list(Path(f"/proc/{p}/fd").iterdir()))
                fd_counts.append((count, str(p)))
            except:
                pass
        fd_counts.sort(reverse=True)
        pids = [str(p) for _, p in fd_counts[:20]]

    print()
    for p in pids:
        st = proc_status(p)
        name = st.get("Name", "?")
        fd_dir = Path(f"/proc/{p}/fd")
        print(color(f"  PID {p} ({name}):", C.YELLOW, C.BOLD))
        try:
            for fd in sorted(fd_dir.iterdir(), key=lambda x: int(x.name) if x.name.isdigit() else 999):
                try:
                    target = os.readlink(str(fd))
                    fc = C.MAGENTA if "socket" in target else (C.YELLOW if "pipe" in target else C.WHITE)
                    print(f"    fd{fd.name:<5} → {color(target, fc)}")
                except:
                    pass
        except PermissionError:
            print(color("    (permission denied)", C.GRAY))
        print()

# ─────────────────────────────────────────────────────────────────────────────
# 6. HASH & VERIFY BINARY
# ─────────────────────────────────────────────────────────────────────────────
def hash_binary(pid, show=True):
    pid = str(pid)
    exe = proc_exe(pid)
    hashes = {}

    if not exe or exe == "(unknown)" or not Path(exe.replace(" (deleted)", "")).exists():
        if show: print(color(f"  [!] Cannot find executable: {exe}", C.YELLOW))
        return hashes

    real_exe = exe.replace(" (deleted)", "")

    try:
        data = Path(real_exe).read_bytes()
        md5    = hashlib.md5(data).hexdigest()
        sha256 = hashlib.sha256(data).hexdigest()
        sha512 = hashlib.sha512(data).hexdigest()

        hashes = {"path": exe, "md5": md5, "sha256": sha256, "sha512": sha512}

        if show:
            print(f"  {color('Path:', C.YELLOW):<25} {exe}")
            print(f"  {color('MD5:', C.YELLOW):<25} {md5}")
            print(f"  {color('SHA256:', C.YELLOW):<25} {sha256}")
            print(f"  {color('SHA512:', C.YELLOW):<25} {sha512[:64]}...")

        log(f"Hash | PID={pid} EXE={exe} MD5={md5} SHA256={sha256}")
    except Exception as e:
        if show: print(color(f"  [!] Hash error: {e}", C.YELLOW))

    return hashes

def hash_binary_interactive():
    section("BINARY INTEGRITY — HASH VERIFICATION", C.GREEN)
    pid = input(color("  Enter PID: ", C.YELLOW)).strip()
    if not pid.isdigit():
        print(color("  [!] Invalid PID", C.RED))
        return
    hash_binary(pid, show=True)
