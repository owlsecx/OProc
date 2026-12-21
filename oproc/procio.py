from __future__ import annotations

import os
from pathlib import Path

def proc_exists(pid):
    return Path(f"/proc/{pid}").exists()

def read_proc(pid, entry, binary=False):
    path = Path(f"/proc/{pid}/{entry}")
    try:
        if binary:
            return path.read_bytes()
        return path.read_text(errors="ignore")
    except (PermissionError, FileNotFoundError, ProcessLookupError):
        return None

def proc_status(pid):
    raw = read_proc(pid, "status")
    if not raw:
        return {}
    result = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            result[k.strip()] = v.strip()
    return result

def proc_cmdline(pid):
    raw = read_proc(pid, "cmdline", binary=True)
    if not raw:
        return ""
    return raw.replace(b'\x00', b' ').decode("utf-8", "ignore").strip()

def proc_exe(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except:
        return "(unknown)"

def proc_cwd(pid):
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except:
        return "(unknown)"

def proc_uid_name(uid):
    try:
        import pwd
        return pwd.getpwuid(int(uid)).pw_name
    except:
        return str(uid)

def all_pids():
    return [int(p) for p in os.listdir("/proc") if p.isdigit() and Path(f"/proc/{p}").is_dir()]
