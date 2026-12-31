from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from .colours import C, color, section
from .logging_setup import log, open_log

OUTPUT_DIR = None

def validate_pid(pid) -> str:
    """Reject non-numeric PIDs (command-injection safety)."""
    s = str(pid).strip()
    if not s.isdigit():
        raise ValueError(f"Invalid PID: {pid!r}")
    return s

def safe_filename(name: str) -> str:
    return "".join(c if c.isalnum() or c in "._-+=" else "_" for c in Path(str(name)).name)[:180]

def safe_output_path(filename: str) -> Path:
    global OUTPUT_DIR
    if OUTPUT_DIR is None:
        OUTPUT_DIR = Path(".")
    base = Path(OUTPUT_DIR).resolve()
    base.mkdir(parents=True, exist_ok=True)
    out = (base / safe_filename(filename)).resolve()
    if out != base and not str(out).startswith(str(base) + os.sep):
        raise ValueError("Path escape blocked")
    return out

SECRET_ENV_RE = re.compile(
    r"^(?!SSH_AUTH_SOCK$|XAUTHORITY$|.*AUTHORITY$)"
    r".*(PASS(WORD|WD|PHRASE)?($|_)|SECRET|TOKEN|API[_-]?KEY|AUTH($|_)|CREDENTIAL|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
    re.I,
)


def set_output_dir(folder) -> bool:
    global OUTPUT_DIR
    os.umask(0o077)                             # dumps hold passwords: only for the owner
    try:
        Path(folder).mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(color(f"  [✘] Cannot create directory {folder}: {e.strerror or e}", C.RED))
        return False
    problem = open_log(folder)
    if problem:
        print(color(f"  [✘] Cannot write into {folder}: {problem}", C.RED))
        return False
    OUTPUT_DIR = Path(folder)
    log(f"Output directory configured: {OUTPUT_DIR}")
    return True


def choose_output_dir():
    """Interactive output directory chooser — user picks where results go."""
    if OUTPUT_DIR is not None:                  # given with --output-dir
        return
    if not sys.stdin.isatty():                  # a script cannot answer
        if not set_output_dir("."):
            sys.exit(1)
        return
    section("OUTPUT STORAGE CONFIGURATION", C.CYAN)
    print(color("  Where should OProc save all forensic results?\n", C.WHITE))

    suggestions = [
        ("/forensics/oproc",       "Default forensics partition"),
        ("/tmp/oproc_session",     "Temporary (RAM-friendly, cleared on reboot)"),
        ("/root/oproc_dumps",      "Root home directory"),
        ("/mnt/usb/oproc",         "External USB/drive (if mounted)"),
        ("custom",                 "Enter a custom path"),
    ]

    for i, (path, desc) in enumerate(suggestions, 1):
        exists_mark = color(" ✔", C.GREEN) if (path != "custom" and Path(path).parent.exists()) else color(" ✗", C.RED)
        print(color(f"  [{i}]", C.CYAN) + f" {path:<35}" + color(f" — {desc}", C.DIM) + exists_mark)

    while True:
        choice = input(color("\n  [»] Choose [1-5]: ", C.YELLOW)).strip()
        if choice in [str(i) for i in range(1, 6)]:
            idx = int(choice) - 1
            if idx == 4:
                custom = input(color("  [»] Enter full path: ", C.CYAN)).strip()
                if not custom:
                    print(color("  [!] Empty path, try again.", C.RED))
                    continue
                wanted = os.path.expanduser(custom)
            else:
                wanted = suggestions[idx][0]
            if set_output_dir(wanted):
                print(color(f"\n  [✔] Output directory set: {wanted}", C.GREEN))
                return
        else:
            print(color("  [!] Invalid choice.", C.RED))

def output_path(filename):
    """Return full output path under OUTPUT_DIR (sanitized)."""
    path = safe_output_path(filename)
    n = 1
    while path.exists():                        # two results within one second
        n += 1
        path = path.with_name(f"{Path(filename).stem}_{n}{path.suffix}")
    return path
