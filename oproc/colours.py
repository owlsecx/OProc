from __future__ import annotations

import os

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

def color(text, *clrs):
    return "".join(clrs) + str(text) + C.RESET

def hr(char="─", width=80, clr=C.RED):
    return color(char * width, clr)

def section(title, clr=C.CYAN):
    pad = (76 - len(title)) // 2
    print()
    print(color("┌" + "─" * 78 + "┐", clr))
    print(color("│" + " " * pad + title + " " * (78 - pad - len(title)) + "│", clr))
    print(color("└" + "─" * 78 + "┘", clr))

def clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def pause():
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
