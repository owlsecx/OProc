from __future__ import annotations

import os
import re
import time
from pathlib import Path

from .colours import C, color, section
from .logging_setup import log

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
    r"(PASS(WORD)?|SECRET|TOKEN|API[_-]?KEY|AUTH|CREDENTIAL|PRIVATE[_-]?KEY|AWS_|AZURE_|GCP_)",
    re.I,
)


def choose_output_dir():
    """Interactive output directory chooser — user picks where results go."""
    global OUTPUT_DIR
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
                OUTPUT_DIR = Path(custom)
            else:
                OUTPUT_DIR = Path(suggestions[idx][0])
            break
        else:
            print(color("  [!] Invalid choice.", C.RED))

    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        print(color(f"\n  [✔] Output directory set: {OUTPUT_DIR}", C.GREEN))
        log(f"Output directory configured: {OUTPUT_DIR}")
    except Exception as e:
        print(color(f"  [✘] Cannot create directory: {e}", C.RED))
        print(color("  [!] Falling back to current directory.", C.YELLOW))
        OUTPUT_DIR = Path(".")

    time.sleep(1)

def output_path(filename):
    """Return full output path under OUTPUT_DIR (sanitized)."""
    return safe_output_path(filename)
