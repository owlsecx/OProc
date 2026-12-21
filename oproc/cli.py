from __future__ import annotations

import argparse

def parse_args():
    parser = argparse.ArgumentParser(
        prog="oproc.py",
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
    return parser.parse_args()
