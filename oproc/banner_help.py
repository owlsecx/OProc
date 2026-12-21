from __future__ import annotations

import platform
import sys
from datetime import datetime

from .colours import C, clear, color, hr, section

BANNER = r"""
  ██████╗ ██████╗ ██████╗  ██████╗   ██████╗
 ██╔═══██╗██╔══██╗██╔══██╗██╔═══██╗ ██╔════╝
 ██║   ██║██████╔╝██████╔╝██║   ██║ ██║
 ██║   ██║██╔═══╝ ██╔══██╗██║   ██║ ██║
 ╚██████╔╝██║     ██║  ██║╚██████╔╝ ╚██████╗
  ╚═════╝ ╚═╝     ╚═╝  ╚═╝ ╚═════╝   ╚═════╝
"""

def banner():
    print(color(BANNER, C.RED))
    print(color("  Process Behavioral & Memory Forensic Analyzer", C.YELLOW, C.BOLD) +
          color("  v1.0", C.ORANGE, C.BOLD))
    print(color("  Tree │ Sockets │ Files │ Strings │ Dump │ IDS │ Timeline", C.WHITE))
    print()
    print(color("  Author : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("  │  owlsec.org", C.CYAN))
    print(color("  OS     : ", C.DIM) + color(platform.system() + " " + platform.release(), C.GRAY))
    print(color("  Host   : ", C.DIM) + color(platform.node(), C.GRAY))
    print(color("  Date   : ", C.DIM) + color(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), C.GRAY))
    print(hr("═", 80, C.RED))

def show_help():
    """Styled, detailed help menu."""
    clear()
    banner()
    section("HELP & USAGE GUIDE — OProc v1.0", C.CYAN)

    help_data = [
        ("GENERAL", [
            ("oproc.py",                       "Launch interactive forensic console (requires root)"),
            ("oproc.py --help",                "Show this help screen"),
            ("oproc.py --version",             "Show version info"),
            ("oproc.py --batch <pid>",         "Run full inspection on PID and exit (scriptable)"),
            ("oproc.py --export json <pid>",   "Export PID inspection to JSON"),
            ("oproc.py --export html <pid>",   "Export PID inspection to HTML report"),
            ("oproc.py --watch <pid>",         "Live monitoring mode for a PID"),
            ("oproc.py --ids",                 "Run Intrusion Detection Scan and exit"),
        ]),
        ("INTERACTIVE MENU", [
            ("[1] Process Tree",               "List all processes with behavioral anomaly detection"),
            ("[2] Deep Inspect PID",           "Full forensic inspection: files, sockets, memory, maps"),
            ("[3] Memory Dump PID",            "Dump readable memory regions to file (compressed)"),
            ("[4] Network Map",                "Live socket/connection map for all or specific PID"),
            ("[5] File Descriptor Map",        "All open file descriptors per process"),
            ("[6] Hash & Verify Binary",       "MD5/SHA256 hash of process executable"),
            ("[7] IDS Scan",                   "Intrusion detection: webshells, reverse shells, miners"),
            ("[8] Timeline Report",            "Generate full forensic timeline (JSON + HTML)"),
            ("[9] Safe Kill + Dump",           "Forensically dump then terminate a PID"),
            ("[0] Exit",                       "Exit OProc"),
        ]),
        ("BEHAVIORAL ALERTS", [
            ("[WEBSHELL?]",                    "Web server process spawned a shell interpreter"),
            ("[HIGH CPU]",                     "Process CPU usage > 80% — possible miner/DoS"),
            ("[HIGH MEM]",                     "Process memory usage > 50% — possible leak/attack"),
            ("[NET TOOL]",                     "Known network tool detected (nc, socat, ncat, etc.)"),
            ("[HIDDEN]",                       "Process name starts with dot or contains null bytes"),
            ("[PTRACE]",                       "Process is being traced — possible debugger attached"),
            ("[DELETED EXE]",                  "Process executable was deleted from disk"),
            ("[SUSPICIOUS ENV]",               "Environment contains suspicious variables (LD_PRELOAD etc.)"),
            ("[CRYPTO MINER?]",                "Process shows patterns consistent with coin mining"),
            ("[REVERSE SHELL?]",               "Outbound shell-like connection detected"),
        ]),
        ("OUTPUT FILES", [
            ("oproc_forensic.log",             "Full audit log (chain of custody)"),
            ("memdump_<pid>_<ts>.gz",          "Compressed memory dump"),
            ("inspect_<pid>_<ts>.json",        "JSON inspection report"),
            ("inspect_<pid>_<ts>.html",        "HTML inspection report"),
            ("predump_<pid>_<ts>.txt",         "Pre-kill forensic snapshot"),
            ("timeline_<ts>.html",             "Full forensic timeline report"),
        ]),
        ("NOTES", [
            ("Root required",                  "Deep /proc inspection needs CAP_SYS_PTRACE or root"),
            ("EDR awareness",                  "Memory reads from /proc/<pid>/mem may trigger EDR/AV"),
            ("Legal use only",                 "Always obtain written authorization before forensic analysis"),
            ("Chain of custody",               "All actions timestamped and logged automatically"),
        ]),
    ]

    for category, items in help_data:
        print()
        print(color(f"  ┌─ {category} ", C.ORANGE, C.BOLD) + color("─" * (74 - len(category)), C.ORANGE))
        for cmd, desc in items:
            print(color(f"  │  {cmd:<35}", C.CYAN) + color(desc, C.WHITE))
        print(color("  └" + "─" * 78, C.ORANGE))

    print()
    print(color("  Examples:", C.YELLOW, C.BOLD))
    print(color("    sudo python3 oproc.py", C.GREEN))
    print(color("    sudo python3 oproc.py --batch 1234", C.GREEN))
    print(color("    sudo python3 oproc.py --export html 1234", C.GREEN))
    print(color("    sudo python3 oproc.py --watch 1234", C.GREEN))
    print(color("    sudo python3 oproc.py --ids", C.GREEN))
    print()
    print(hr("═", 80, C.RED))

def show_version():
    print(color("\n  OProc — Process Behavioral & Memory Forensic Analyzer", C.CYAN, C.BOLD))
    print(color("  Version  : ", C.DIM) + color("1.0 (OS-Grade Forensic Edition)", C.YELLOW))
    print(color("  Author   : ", C.DIM) + color("khaled.s.haddad", C.CYAN))
    print(color("  Website  : ", C.DIM) + color("owlsec.org", C.CYAN))
    print(color("  Platform : ", C.DIM) + color(f"Python {sys.version.split()[0]} on {platform.system()} {platform.machine()}", C.GRAY))
    print(color("  Build    : ", C.DIM) + color("Debian Linux / OS-integrated forensic tool", C.GRAY))
    print()

# ─────────────────────────────────────────────────────────────────────────────
# FORENSIC WARNING
# ─────────────────────────────────────────────────────────────────────────────
def forensic_warning():
    print()
    print(color("╔" + "═" * 78 + "╗", C.RED))
    print(color("║" + " " * 78 + "║", C.RED))
    print(color("║" + "  ⚠  PROCESS FORENSIC WARNING — READ BEFORE PROCEEDING  ⚠".center(78) + "║", C.RED, C.BOLD))
    print(color("║" + " " * 78 + "║", C.RED))
    lines = [
        "  • Inspecting process memory via /proc/mem may be detected by EDR/AV.",
        "  • Dumping memory of live processes can cause instability or crashes.",
        "  • All actions are timestamped and logged to oproc_forensic.log.",
        "  • Unauthorized use of this tool against systems you do not own or",
        "    have written permission to test is illegal and unethical.",
        "  • This tool is intended for authorized forensic and security research.",
    ]
    for line in lines:
        print(color("║  " + color(line, C.YELLOW) + " " * (76 - len(line)) + "  ║", C.RED))
    print(color("║" + " " * 78 + "║", C.RED))
    print(color("╚" + "═" * 78 + "╝", C.RED))
    print()
    ans = input(color("  [?] I accept these risks and have legal authorization (yes/no): ", C.WHITE)).strip().lower()
    if ans not in ("yes", "y"):
        print(color("\n  [!] Authorization not confirmed. Exiting.\n", C.RED))
        sys.exit(0)
