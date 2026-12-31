from __future__ import annotations

import platform
from datetime import datetime

from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__


def _page(title, meta, body):
    return html_page("OProc", __version__, f"{__author__} · {__website__}", title,
                     [("Host", platform.node()), ("Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")), *meta], body)


def _level(level):
    return (html_chip(level, "high" if level == "ALERT" else "info"), "")


def _hits(hits):
    return html_table(["Level", "PID", "Name", "User", "Findings", "Program", "Command line"],
                      [[_level(h["level"]), h["pid"], h["name"], h["user"], "; ".join(f"{r['rule']}: {r['detail']}" for r in h["rules"]), h["exe"], h["cmd"]]
                       for h in hits], True) if hits else "<p>nothing found</p>"


def render_scan_report(hits, seen, closed):
    """The scan of every process as a self-contained page; every text is escaped."""
    alerts = sum(h["level"] == "ALERT" for h in hits)
    body = html_tiles([("Processes", str(seen), ""), ("With an alert", str(alerts), ""), ("With notes only", str(len(hits) - alerts), ""),
                       ("Not readable", str(closed), "")])
    return _page("Process scan", [], body + "<h2>Findings</h2>" + html_search("Filter…") + _hits(hits))


def render_inspection(report):
    """One process."""
    s = report["sections"]
    texts = s["memory_strings"]
    body = html_tiles([("PID", report["pid"], s["basic"].get("Name", "")), ("Findings", str(len(s["alerts"])), ""),
                       ("Open files", str(len(s["fd_map"])), ""), ("Noted strings", str(sum(t["interesting"] for t in texts)), "")])
    if s["alerts"]:
        body += "<h2>Findings</h2>" + html_table(["Mark"], [[a] for a in s["alerts"]])
    body += "<h2>Process</h2>" + html_table(["Field", "Value"], list(s["basic"].items()))
    body += "<h2>Program file</h2>" + (html_table(["Field", "Value"], list(s["hashes"].items())) if s["hashes"] else "<p>not readable</p>")
    body += "<h2>Tables</h2>" + html_search("Filter files, variables, strings…")
    for title, headers, rows in (("File descriptors", ["FD", "Target"], list(s["fd_map"].items())),
                                 ("Environment", ["Name", "Value"], list(s["env"].items())),
                                 ("Memory maps", ["Name", "Regions"], sorted(s["maps_summary"].items(), key=lambda x: -x[1])),
                                 ("Strings in memory", ["Noted", "Text", "Region"], [["yes" if t["interesting"] else "", t["string"], t["region"]] for t in texts])):
        body += f"<h2>{title}</h2>" + (html_table(headers, rows, True) if rows else "<p>none or not readable</p>")
    return _page(f"Process {report['pid']}", [], body)


def render_timeline(data):
    """The snapshot of the whole system, processes by start time."""
    body = html_tiles([("Processes", str(len(data["processes"])), ""), ("Connections", str(len(data["network"])), ""),
                       ("With findings", str(len(data["ids_hits"])), "")])
    body += "<h2>Findings</h2>" + html_search("Filter every table…") + _hits(data["ids_hits"])
    body += "<h2>Processes by start time</h2>" + html_table(["Started", "PID", "PPID", "User", "Name", "Program", "Command line"],
                                                            [[p["started"], p["pid"], p["ppid"], p["user"], p["name"], p["exe"], p["cmd"]] for p in data["processes"]], True)
    body += "<h2>Network</h2>" + (html_table(["Protocol", "State", "Local", "Remote", "Processes"],
                                             [[n["proto"], n["state"], n["local"], n["remote"], n["processes"]] for n in data["network"]], True)
                                  if data["network"] else "<p>none, or ss is not installed</p>")
    return _page("System timeline", [("Kernel", data["kernel"])], body)
