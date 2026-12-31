from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import subprocess
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .colours import C, color, hr, plain, section
from .detect import SUSPICIOUS_ENV_VARS, deleted_program, detect_anomalies
from .html_report import render_inspection
from .logging_setup import log, logger
from .paths import output_path, validate_pid
from .procio import all_pids, memory_regions, proc_cmdline, proc_cwd, proc_exe, proc_exists, proc_start, proc_status, proc_uid_name, read_proc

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
            parts = line.split(None, 6)         # a name may hold blanks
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
                f"{color(plain(comm), C.GREEN):<29}"
                f"{alert_str}"
            )
            print(row)

            log_alert = " ".join(plain(a) for a in alerts)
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
        return None
    pid = str(pid)

    if not proc_exists(pid):
        print(color(f"  [!] PID {pid} does not exist.", C.RED))
        return None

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
        ("Started",   datetime.fromtimestamp(proc_start(pid)).strftime("%Y-%m-%d %H:%M:%S")),
        ("Cmdline",   cmd),
    ]
    for k, v in rows:
        shown = plain(v)
        print(f"  {color(k+':', C.YELLOW):<25} {shown[:200] + ('...' if len(shown) > 200 else '')}")

    report["sections"]["basic"] = {k: plain(v) for k, v in rows}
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

    report["sections"]["alerts"] = [plain(a) for a in alerts]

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
                print(f"  {color('fd'+fd.name+':', C.CYAN):<12} {color(plain(target), fd_color)}")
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
                print(f"  {color(k, highlight)}={plain(v)[:100]}")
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
            label = parts[5] if len(parts) > 5 else "[anon]"
            key   = label.split("/")[-1] if "/" in label else label
            map_summary[key] += 1
            if "x" in perms and "w" in perms and label == "[anon]":
                anon_exec_count += 1

        for lib, count in sorted(map_summary.items(), key=lambda x: -x[1])[:20]:
            print(f"  {color(str(count)+'x', C.YELLOW):<8} {lib}")

        if anon_exec_count > 0:
            print(color(f"\n  [!] WARNING: {anon_exec_count} anonymous memory regions are writable AND executable (JIT compiler or injected code)", C.RED, C.BOLD))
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
        out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(color(f"\n  [✔] JSON report saved: {out}", C.GREEN))

    if export_fmt in ("html", "both"):
        out = output_path(f"inspect_{pid}_{ts}.html")
        out.write_text(render_inspection(report), encoding="utf-8", errors="replace")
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

    regions = [x for x in memory_regions(pid) if "r" in x[2] and not x[3].startswith("/") and x[3] not in ("[vvar]", "[vsyscall]", "[vvar_vclock]")]
    if not regions:
        if show: print(color("  [!] Cannot read maps", C.YELLOW))
        return results
    others, noted, cut = [], [], 0
    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem_f:
            for start, end, _perms, name in regions:
                for _offset, chunk in read_region(mem_f, start, end):
                    for s in re.findall(rb"[ -~]{7,}", chunk):
                        text = s.decode("ascii")
                        if INTERESTING.search(text):
                            if len(noted) < MAX_NOTED:
                                noted.append({"string": text[:500], "region": name or "[anon]", "interesting": True})
                            else:
                                cut += 1
                        elif len(others) < limit:
                            others.append({"string": text[:200], "region": name or "[anon]", "interesting": False})
    except PermissionError:
        if show: print(color("  [!] Permission denied for /proc/mem (need root)", C.YELLOW))
    except OSError as e:
        if show: print(color(f"  [!] String scan error: {e}", C.YELLOW))

    results = noted + others
    if show:
        for entry in results[:limit]:
            mark = color(" ◄ INTERESTING", C.RED) if entry["interesting"] else ""
            print(f"  {color(entry['string'][:100], C.RED if entry['interesting'] else C.DIM)}{mark}")
        if len(results) > limit:
            print(color(f"\n  ... {len(results) - limit} more in a saved report", C.GRAY))
        if cut:
            print(color(f"  ... {cut} more noted strings than the {MAX_NOTED} that are kept", C.YELLOW))
    return results


MAX_NOTED = 2000                                # noted strings kept per process
STEP = 4 * 1024 * 1024


def read_region(mem_f, start, end):
    """(address, bytes) pieces of a region; what cannot be read is left out."""
    at = start
    while at < end:
        try:
            mem_f.seek(at)
            data = mem_f.read(min(STEP, end - at))
        except (OSError, OverflowError, ValueError):
            return
        if not data:
            return
        yield at, data
        at += len(data)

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
        return False

    section(f"MEMORY DUMP — PID {pid}", C.MAGENTA)

    ts = int(time.time())
    dump_file = output_path(f"memdump_{pid}_{ts}.gz")
    total_written = 0
    regions_dumped = 0

    print(color(f"  [*] Output: {dump_file}", C.CYAN))
    print(color("  [*] Reading memory regions...\n", C.CYAN))

    try:
        regions = [x for x in memory_regions(pid) if "r" in x[2]]
        if not regions:
            print(color("  [!] Cannot read memory maps", C.RED))
            return False
        missing = []
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem_f, gzip.open(str(dump_file), "wb", compresslevel=3) as gz:
            for i, (start, end, perms, name) in enumerate(regions):
                got = 0
                for _at, data in read_region(mem_f, start, end):
                    if not got:
                        gz.write(f"\n=== REGION {i}: {hex(start)}-{hex(end)} perms={perms} name={name or '[anon]'} ===\n".encode())
                    gz.write(data)
                    got += len(data)
                total_written += got
                if got:
                    regions_dumped += 1
                    print(color(f"  [+] {hex(start)}-{hex(end)} ({got // 1024}KB) {plain(name)}", C.GREEN))
                if got < end - start:
                    missing.append(f"{hex(start)}-{hex(end)} {name}")

        print()
        if missing:
            print(color(f"  [!] {len(missing)} region(s) not or only partly readable: " + plain(", ".join(missing[:4])), C.YELLOW))
        print(color("  [✔] Dump complete!" if regions_dumped else "  [✘] Nothing could be read.", C.GREEN if regions_dumped else C.RED, C.BOLD))
        print(f"  {color('Regions dumped:', C.YELLOW)} {regions_dumped}")
        print(f"  {color('Total size:', C.YELLOW)} {total_written // 1024} KB")
        print(f"  {color('Saved to:', C.YELLOW)} {dump_file}")
        log(f"Memory dump | PID={pid} Regions={regions_dumped} Bytes={total_written} File={dump_file}")
        return regions_dumped > 0

    except PermissionError:
        print(color("  [✘] Permission denied — root required", C.RED))
    except Exception as e:
        print(color(f"  [✘] Dump failed: {e}", C.RED))
        logger.error(f"Dump PID={pid} failed: {e}")
    return False

# ─────────────────────────────────────────────────────────────────────────────
# 4. NETWORK MAP
# ─────────────────────────────────────────────────────────────────────────────
def connections(pid=None):
    """Every TCP and UDP socket as ss shows it; None when ss is missing."""
    try:
        out = subprocess.run(["ss", "-tuanpH"], capture_output=True, text=True, timeout=15, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        owners = re.findall(r'"([^"]*)",pid=(\d+)', parts[6] if len(parts) > 6 else "")
        if pid and str(pid) not in [p for _n, p in owners]:
            continue
        rows.append({"proto": parts[0], "state": parts[1], "local": parts[4], "remote": parts[5],
                     "processes": ", ".join(dict.fromkeys(f"{n}({p})" for n, p in owners))})
    return rows


def network_map(pid=None):
    section("LIVE NETWORK CONNECTION MAP", C.BLUE)
    print()
    print(color(f"  {'PROTO':<7}{'STATE':<12}{'LOCAL':<32}{'REMOTE':<32}PROCESSES", C.CYAN))
    print(hr("─", 100, C.GRAY))
    rows = connections(pid)
    if rows is None:
        print(color("  [!] ss is not installed (package iproute2)", C.RED))
        return
    for r in rows:
        s_color = C.GREEN if r["state"] == "ESTAB" else (C.YELLOW if r["state"] == "LISTEN" else C.GRAY)
        local_only = r["remote"].startswith(("127.", "0.0.0.0", "*", "[::1]", "[::]"))
        print(f"  {color(r['proto'].ljust(7), C.BLUE)}{color(r['state'].ljust(12), s_color)}"
              f"{r['local']:<32}{color(r['remote'].ljust(32), C.GRAY if local_only else C.RED)}{color(plain(r['processes']) or '-', C.GREEN)}")
    print(color(f"\n  [✔] {len(rows)} socket(s).", C.GREEN))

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
                    print(f"    fd{fd.name:<5} → {color(plain(target), fc)}")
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

    if exe == "(unknown)":
        if show: print(color("  [!] No executable: a kernel thread, or not readable by this user", C.YELLOW))
        return hashes

    try:
        # /proc/PID/exe is the program in memory, also when its file was deleted or replaced
        md5, sha256, sha512 = hashlib.md5(), hashlib.sha256(), hashlib.sha512()
        with open(f"/proc/{pid}/exe", "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                for h in (md5, sha256, sha512):
                    h.update(block)
        md5, sha256, sha512 = md5.hexdigest(), sha256.hexdigest(), sha512.hexdigest()
        hashes = {"path": exe, "md5": md5, "sha256": sha256, "sha512": sha512}
        gone = deleted_program(exe)
        if gone:
            hashes["note"] = {"replaced": "the file was replaced since the start", "deleted": "the file is deleted", "fileless": "there is no file"}[gone]

        if show:
            print(f"  {color('Path:', C.YELLOW):<25} {exe}")
            print(f"  {color('MD5:', C.YELLOW):<25} {md5}")
            print(f"  {color('SHA256:', C.YELLOW):<25} {sha256}")
            print(f"  {color('SHA512:', C.YELLOW):<25} {sha512}")
            if gone:
                print(color(f"  [!] {hashes['note']}; these are the hashes of the running program", C.YELLOW))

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
