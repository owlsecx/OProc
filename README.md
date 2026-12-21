<h1 align="center">🦉 OProc</h1>

<p align="center"><b>Process Behavioral & Memory Forensic Analyzer</b><br/>
tree tracking · socket/file mapping · memory strings · dump · IDS</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Inspect only systems you own or are explicitly
> permitted to assess. The deep forensic modules require **root**.

## 📌 Overview

OProc is a **live process forensic console** for Linux. It walks the **process
tree**, performs **deep per-PID inspection**, maps **sockets and file
descriptors**, scans and **dumps process memory**, detects **behavioral
anomalies**, runs an **IDS rule scan**, builds a **forensic timeline**, reviews
**namespaces**, hashes **binaries**, extracts **environment secrets**, and
writes an **HTML report** — reading everything through `/proc`. It runs as an
interactive console or via direct CLI flags, and logs every action.

## 💭 Why I built this

When a box looks compromised, the questions are always the same: what is this
PID, who started it, what is it talking to, what's in its memory, does it match
anything suspicious? Answering them means juggling `ps`, `lsof`, `ss`,
`/proc/<pid>/maps`, `gcore` and a notebook. I wanted one root console that walks
the tree, inspects a PID end to end, maps its sockets and FDs, scans its memory,
flags anomalies against IDS rules, and writes a timeline and an HTML report.

## ✨ Features

- **Tree** — full process-tree tracking and PID comparison
- **Inspect** — deep per-PID inspection (status, cmdline, exe, cwd, maps, FDs)
- **Network** — socket map and open file-descriptor map
- **Memory** — string scanning and full memory dumps
- **Detection** — behavioral anomaly detection, IDS rule scan, forensic timeline
- **Extras** — namespace review, binary hashing, environment-secret extraction, HTML report, live watch
- Interactive console TUI, direct CLI flags, and an action log

## 📥 Install

```bash
git clone https://github.com/owlsecx/OProc.git
cd OProc
pip install .           # installs the `OProc` command
# or: python3 -m oproc
```

Pure standard library — no third-party dependencies. Needs **root** for deep
inspection.

## 🚀 Usage

```bash
sudo OProc                      # interactive console
sudo OProc --watch 1234         # live-watch a PID
OProc --version
OProc --help
```

## 🗂️ Project layout

A Python package (`oproc/`): `colours`, `logging_setup`, `paths`, `banner_help`,
`procio`, `detect`, `forensics`, `html_report`, `ids`, `timeline`, `actions`,
`cli`, `menu` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
