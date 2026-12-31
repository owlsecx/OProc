from __future__ import annotations

import os
import sys

from .actions import batch_mode, compare_pids, dump_env_secrets, live_watch, show_namespaces
from .banner_help import banner, forensic_warning, show_help, show_version
from .cli import parse_args
from .colours import C, clear, color
from .forensics import deep_inspect_pid
from .ids import ids_scan
from .interrupt import single_interrupt
from .menu import interactive_loop
from .paths import choose_output_dir, set_output_dir
from .timeline import generate_timeline

def main():
    args = parse_args()

    if args.help:
        show_help()
        sys.exit(0)

    if args.version:
        show_version()
        sys.exit(0)

    if os.getuid() != 0:
        print(color("\n  [!] OProc requires root privileges for deep forensic inspection.\n", C.RED), file=sys.stderr)
        sys.exit(1)

    single_interrupt()
    try:
        sys.exit(run(args))
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted.\n", C.YELLOW))
        sys.exit(130)
    except EOFError:
        print(color("\n\n  [!] Shutting down OProc.\n", C.MAGENTA))
        sys.exit(0)
    except OSError as e:
        print(color(f"\n  [✘] {e}", C.RED), file=sys.stderr)
        sys.exit(1)


def run(args) -> int:
    """Exit status: 0 good, 1 something could not be done, 2 the scan has alerts."""
    direct = args.watch or args.ids or args.timeline or args.env_secrets or args.namespaces or args.compare or args.batch or args.export
    if args.output_dir and not set_output_dir(args.output_dir):
        return 1
    if (args.watch or args.ids or args.batch or args.export or args.timeline) and not args.no_warn and sys.stdin.isatty():
        clear(); banner(); forensic_warning()
    if direct:
        choose_output_dir()
    if args.watch:
        return 0 if live_watch(args.watch) else 1
    if args.ids:
        return 2 if ids_scan() else 0
    if args.timeline:
        generate_timeline()
        return 0
    if args.env_secrets:
        return 1 if dump_env_secrets(args.env_secrets) is None else 0
    if args.namespaces:
        return 0 if show_namespaces(args.namespaces) else 1
    if args.compare:
        return 1 if compare_pids(*args.compare) is None else 0
    if args.batch:
        return 0 if batch_mode(args.batch, export_fmt=args.export or "json") else 1
    if args.export:
        return 0 if deep_inspect_pid(args.pid, export_fmt=args.export) else 1

    # Interactive mode
    clear()
    banner()
    if not args.no_warn:
        forensic_warning()
    choose_output_dir()
    clear()
    banner()
    interactive_loop()
    return 0
