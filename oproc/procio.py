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
    except OSError:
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

def proc_env(pid):
    """Environment of a process as a dict, None if it cannot be read."""
    raw = read_proc(pid, "environ", binary=True)
    if raw is None:
        return None
    pairs = (item.decode("utf-8", "replace").partition("=") for item in raw.split(b"\x00") if b"=" in item)
    return {k: v for k, _, v in pairs}

def proc_start(pid):
    """Start time in seconds since 1970, 0 if unknown."""
    stat = read_proc(pid, "stat") or ""
    try:
        ticks = int(stat.rpartition(")")[2].split()[19])
        with open("/proc/stat") as f:
            boot = next(int(line.split()[1]) for line in f if line.startswith("btime"))
        return boot + ticks / os.sysconf("SC_CLK_TCK")
    except (ValueError, IndexError, StopIteration, OSError):
        return 0

def memory_regions(pid):
    """(start, end, permissions, name) of every mapping; name "" = anonymous."""
    out = []
    for line in (read_proc(pid, "maps") or "").splitlines():
        parts = line.split(None, 5)
        if len(parts) >= 5:
            start, end = (int(x, 16) for x in parts[0].split("-"))
            out.append((start, end, parts[1], parts[5].strip() if len(parts) > 5 else ""))
    return out

def network_sockets():
    """inode -> (protocol, remote address, state) of TCP and UDP sockets."""
    out = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for line in (read_proc("net", proto) or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) > 9:
                out[parts[9]] = (proto, parts[2], parts[3])
    return out

def shell_on_socket(pid):
    """Does the program read or write its standard streams over the network?"""
    sockets = None
    for fd in ("0", "1", "2"):
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:["):
            sockets = network_sockets() if sockets is None else sockets
            if target[8:-1] in sockets:
                return True
    return False
