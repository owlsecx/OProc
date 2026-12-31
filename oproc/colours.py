from __future__ import annotations

import os
import re
import sys

class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    BLUE     = "\033[94m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    DIM      = "\033[2m"
    UNDER    = "\033[4m"
    BLINK    = "\033[5m"
    BG_RED   = "\033[41m"
    BG_BLACK = "\033[40m"
    ORANGE   = "\033[38;5;214m"
    GRAY     = "\033[38;5;245m"
    PINK     = "\033[38;5;213m"

if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or "--no-color" in sys.argv:
    for _name in [n for n in vars(C) if n.isupper()]:
        setattr(C, _name, "")

def color(text, *clrs):
    return "".join(clrs) + str(text) + C.RESET

_CONTROL = {c: "\\x%02x" % c for c in (*range(9), *range(11, 32), *range(127, 160))}

def plain(text):
    """Without colours and control characters: a process chooses its name itself."""
    return re.sub(r"\033\[[0-9;]*m", "", str(text)).translate(_CONTROL)

def hr(char="─", width=80, clr=C.RED):
    return color(char * width, clr)

def section(title, clr=C.CYAN):
    pad = (76 - len(title)) // 2
    print()
    print(color("┌" + "─" * 78 + "┐", clr))
    print(color("│" + " " * pad + title + " " * (78 - pad - len(title)) + "│", clr))
    print(color("└" + "─" * 78 + "┘", clr))

def clear():
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)

def pause():
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
