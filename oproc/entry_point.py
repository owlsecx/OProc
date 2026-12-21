from __future__ import annotations

import os
import sys

from .actions import batch_mode, compare_pids, dump_env_secrets, live_watch, show_namespaces
from .banner_help import banner, forensic_warning, show_help, show_version
from .cli import parse_args
from .colours import C, clear, color
from .ids import ids_scan
from .menu import interactive_loop
from .paths import choose_output_dir

def main():
    args = parse_args()

    if args.help:
        show_help()
        sys.exit(0)

    if args.version:
        show_version()
        sys.exit(0)

    if os.getuid() != 0:
        print(color("\n  [!] OProc requires root privileges for deep forensic inspection.\n", C.RED))
        sys.exit(1)

    if args.watch:
        if not args.no_warn:
            clear(); banner(); forensic_warning()
        choose_output_dir()
        live_watch(args.watch)
        sys.exit(0)

    if args.ids:
        if not args.no_warn:
            clear(); banner(); forensic_warning()
        choose_output_dir()
        ids_scan()
        sys.exit(0)

    if getattr(args, "env_secrets", None):
        choose_output_dir()
        dump_env_secrets(args.env_secrets)
        sys.exit(0)

    if getattr(args, "namespaces", None):
        choose_output_dir()
        show_namespaces(args.namespaces)
        sys.exit(0)

    if getattr(args, "compare", None):
        choose_output_dir()
        compare_pids(args.compare[0], args.compare[1])
        sys.exit(0)

    if args.batch:
        if not args.no_warn:
            clear(); banner(); forensic_warning()
        batch_mode(args.batch, export_fmt=args.export or "json")
        sys.exit(0)

    # Interactive mode
    try:
        clear()
        banner()
        if not args.no_warn:
            forensic_warning()
        choose_output_dir()
        clear()
        banner()
        interactive_loop()
    except EOFError:
        print(color("\n\n  [!] Shutting down OProc. Stay forensic.\n", C.MAGENTA))
        sys.exit(0)
