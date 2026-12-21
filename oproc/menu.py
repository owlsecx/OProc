from __future__ import annotations

import sys

from .actions import compare_pids, dump_env_secrets, export_tree_csv, safe_kill_pid, show_namespaces
from .banner_help import banner, show_help
from .colours import C, clear, color, pause
from .forensics import deep_inspect_pid, dump_memory, fd_map_all, get_process_tree, hash_binary_interactive, network_map
from .ids import ids_scan
from .logging_setup import log
from .paths import validate_pid
from .timeline import generate_timeline

MENU_ITEMS = [
    ("1", "Process Tree",           "Behavioral anomaly detection across all processes"),
    ("2", "Deep Inspect PID",       "Full forensic: files, sockets, memory, maps, hashes"),
    ("3", "Memory Dump PID",        "Dump readable memory regions (compressed .gz)"),
    ("4", "Network Map",            "Live socket/connection map (all or by PID)"),
    ("5", "File Descriptor Map",    "All open FDs by process"),
    ("6", "Hash & Verify Binary",   "MD5/SHA256/SHA512 hash of process executable"),
    ("7", "IDS Scan",               "Intrusion detection scan — all running processes"),
    ("8", "Forensic Timeline",      "Generate JSON + HTML full system snapshot"),
    ("9", "Safe Kill + Dump",       "Forensic dump then terminate a process"),
    ("A", "Env Secrets Scan",       "Flag secret-like variables in /proc/PID/environ"),
    ("B", "Namespaces / Cgroup",    "Show NS links, cgroup, caps, seccomp"),
    ("C", "Compare Two PIDs",       "Side-by-side process snapshot diff"),
    ("D", "Export Tree CSV",        "Process tree → CSV under output dir"),
    ("H", "Help",                   "Full usage guide and feature reference"),
    ("0", "Exit",                   "Shutdown OProc"),
]

def print_menu():
    print()
    print(color("  ┌─ FORENSIC CONSOLE ─────────────────────────────────────────────────┐", C.RED))
    for key, name, desc in MENU_ITEMS:
        k_color = C.RED if key.isdigit() else C.CYAN
        sep = color("│", C.RED)
        print(f"  {sep} {color('['+key+']', k_color, C.BOLD)}  {color(name+':', C.WHITE):<30} {color(desc, C.DIM):<42} {sep}")
    print(color("  └────────────────────────────────────────────────────────────────────┘", C.RED))
    print()

def interactive_loop():
    while True:
        print_menu()
        cmd = input(color("  [»] OProc > ", C.RED, C.BOLD)).strip().upper()

        if cmd == '1':
            get_process_tree()
        elif cmd == '2':
            pid = input(color("  Enter PID: ", C.YELLOW)).strip()
            fmt = input(color("  Export format? [json/html/both/none]: ", C.CYAN)).strip().lower()
            fmt = fmt if fmt in ("json","html","both") else None
            try:
                deep_inspect_pid(validate_pid(pid), export_fmt=fmt)
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == '3':
            pid = input(color("  Enter PID to dump memory: ", C.MAGENTA)).strip()
            try:
                dump_memory(validate_pid(pid))
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == '4':
            pid = input(color("  Enter PID (or ENTER for all): ", C.CYAN)).strip()
            network_map(pid if pid.isdigit() else None)
        elif cmd == '5':
            fd_map_all()
        elif cmd == '6':
            hash_binary_interactive()
        elif cmd == '7':
            ids_scan()
        elif cmd == '8':
            generate_timeline()
        elif cmd == '9':
            pid = input(color("  Enter PID to KILL: ", C.RED)).strip()
            try:
                safe_kill_pid(validate_pid(pid))
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == 'A':
            pid = input(color("  Enter PID: ", C.YELLOW)).strip()
            try:
                dump_env_secrets(pid)
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == 'B':
            pid = input(color("  Enter PID: ", C.YELLOW)).strip()
            try:
                show_namespaces(pid)
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == 'C':
            a = input(color("  PID A: ", C.YELLOW)).strip()
            b = input(color("  PID B: ", C.CYAN)).strip()
            try:
                compare_pids(a, b)
            except ValueError as e:
                print(color(f"  [✘] {e}", C.RED))
        elif cmd == 'D':
            export_tree_csv()
        elif cmd == 'H':
            show_help()
        elif cmd == '0':
            print(color("\n  [!] Shutting down OProc. Stay forensic.\n", C.MAGENTA))
            log("OProc session ended by user")
            sys.exit(0)
        else:
            print(color("  [✘] Invalid choice.", C.RED))

        pause()
        clear()
        banner()
