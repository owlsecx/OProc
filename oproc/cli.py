from __future__ import annotations

import argparse

def parse_args():
    parser = argparse.ArgumentParser(
        prog="OProc",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--help",    "-h",  action="store_true")
    parser.add_argument("--version", "-v",  action="store_true")
    parser.add_argument("--batch",   metavar="PID")
    parser.add_argument("--export",  metavar="FMT", choices=["json","html","both"])
    parser.add_argument("--watch",   metavar="PID")
    parser.add_argument("--ids",     action="store_true")
    parser.add_argument("--no-warn", action="store_true")
    parser.add_argument("--env-secrets", metavar="PID", help="Scan environ for secret-like keys")
    parser.add_argument("--namespaces", metavar="PID", help="Show namespaces/cgroup for PID")
    parser.add_argument("--compare", nargs=2, metavar=("PID_A", "PID_B"), help="Compare two PIDs")
    parser.add_argument("--timeline", action="store_true", help="Write the system snapshot")
    parser.add_argument("--output-dir", metavar="DIR", help="Where results go")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("pid", nargs="?", help="PID for --export")
    args = parser.parse_args()
    if args.export and not (args.batch or args.pid):
        parser.error("--export needs a PID")
    if args.pid and not args.export:
        parser.error(f"unknown argument: {args.pid}")
    for pid in (args.batch, args.pid, args.watch, args.env_secrets, args.namespaces, *(args.compare or [])):
        if pid is not None and not pid.isdigit():
            parser.error(f"not a PID: {pid}")
    return args
