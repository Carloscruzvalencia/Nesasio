<div align="center">

[Español](README.md) · **English**

<br/>

<img src="assets/banner.png?v=3" alt="Nesasio Banner" width="480" />

# Nesasio
### Live auditing for Windows services, scheduled tasks, processes & network

[![Latest Release](https://img.shields.io/github/v/release/Carloscruzvalencia/Nesasio?style=flat-square&color=2563EB&label=Release)](https://github.com/Carloscruzvalencia/Nesasio/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Carloscruzvalencia/Nesasio/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Carloscruzvalencia/Nesasio/actions/workflows/ci.yml)
[![Python](assets/badges/python.svg)](https://www.python.org/)
[![Windows](assets/badges/windows.svg)](https://microsoft.com)
[![Deps](assets/badges/deps.svg)](#)
[![Engine](assets/badges/api.svg)](#)
[![Privacy](assets/badges/privacy.svg)](PRIVACY.md)
[![License](assets/badges/license.svg)](LICENSE)
[![Cost](assets/badges/cost.svg)](LICENSE)
[![Built with Gemini · Antigravity](assets/badges/built-with.svg)](#)

</div>

> [!CAUTION]
> **DANGER: THIS APP CAN DAMAGE AND DISABLE YOUR DEVICE. USE IT AT YOUR OWN RISK.**
> **Exclusively for advanced users and system administrators.**
> Nesasio manages Windows services, scheduled tasks, processes, NTFS/ACL permissions, Firewall rules, and Registry policies with Administrator and `SYSTEM` privileges. Misuse can cause **boot failures, render the OS unusable, data loss, or void the manufacturer warranty**. **Create a full backup and a System Restore Point before changing anything.**

---

## Table of Contents

- [What it solves](#what-it-solves)
- [Screenshots](#screenshots)
- [The 4 tabs in detail](#the-4-tabs-in-detail)
- [Safety by design](#safety-by-design)
- [Technical comparison](#technical-comparison)
- [Installation & quick start](#installation--quick-start)
- [FAQ](#faq)
- [Privacy, disclaimer & license](#privacy-disclaimer--license)

---

## What it solves

Windows 10/11 runs dozens of background services, scheduled tasks, and agents that re-enable themselves after updates or fail silently. Generic "debloat" scripts apply blind changes, swallow permission errors, and leave no backups or audit trail.

**Nesasio** replaces blind scripts with a **100% local live control panel** (Python stdlib + native Win32/ETW, **zero external `pip` packages**) showing what runs, **which drive it writes to**, **what re-enabled itself**, and **exactly which actions failed due to permissions**.

## Estimated System Impact

Typical ranges on a standard Windows 10/11 installation (**actual gains depend on your hardware and installed software**):

| Metric | What you can typically expect |
| :--- | :--- |
| **Background services, tasks & telemetry** | **45 to 75 fewer** background services/tasks (with `[SYSTEM]` shield & persistent discovery timestamps) |
| **Free RAM / Idle CPU** | **+0.8 GB to +2.5 GB** free RAM · Idle CPU down from 3–8% with spikes to **0–1% steady** |
| **Kernel Handles** | **−25% to −45%** lower kernel handle pressure |
| **Recent change diagnostics** | Instant (**24h / 7-day**) detection of any newly registered service or scheduled task after installing software |
| **Focused footprint** | Laser-focused **4-tab** suite: **Performance**, **Audit**, **Tasks** & **Alerts** (**53 automated tests** & `SHA256SUMS.txt`) |

---

## Screenshots

| Performance (ETW, network, idle time & write drive) | Audit (deep scan & `[SYSTEM]` shield) |
| :---: | :---: |
| ![Performance](assets/screenshots/rendimiento.png) | ![Audit](assets/screenshots/auditoria.png) |

| Tasks (metadata, signatures, TaskCache & XML) | Live Notifications |
| :---: | :---: |
| ![Tasks](assets/screenshots/tareas.png) | ![Notifications](assets/screenshots/notificaciones.png) |

---

## The 4 tabs in detail

| Tab | Key capabilities |
| :--- | :--- |
| **Performance** | Per-PID TCP/UDP (QUIC) network via **ETW** (`Microsoft-Windows-Kernel-Network`), **Today/Month** totals, exact NIC speed (`GetIfTable2`), **per-drive writes (`C:`, `D:`…) via ETW** (`Microsoft-Windows-Kernel-File`), **≥ 5-day no-network detector (`⏱ Xd`)** with suggestion tooltip, **batch Out+In Firewall block**, **NTFS/ACL disk lock** (`icacls` with prior backup), Grouped / PID Tree view, `.cat` signatures, native icons, Inspector & DLL finder. |
| **Audit** | Live 1s monitor, **brute-force Deep Scan** (SCM vs Registry for hidden services & `0x40` per-user templates, `TaskCache\Tree`/SD Tarrask, `Run`/`RunOnce`, Startup, `IFEO`, `AppInit_DLLs`, `Winlogon`, `BootExecute`, `LSA`, WMI), **`Windows Persistent`** bookmarks (with investigation notes), **`Disabled Forever`** auto-reblock (auto-flags loops after 3 hits), **`Always Stop (Auto-Kill)`**, **Guardian** mode, exact first-seen timestamps & explicit `[ERROR]` / *Access denied* reporting. |
| **Tasks** | Forensic Task Scheduler replacement: author, account, `Highest` run level, creation date, readable triggers, next/last run, translated exit codes, Authenticode signatures, `TaskCache`/orphan XML anomalies, **XML Inspector**, prior XML backup & **double verification** (`Verify` button + post-disable API and XML `<Enabled>` check). |
| **Alerts** | Embedded tab with live amber unread badge: tracks **re-enabled items**, **start attempts** (Guardian, Auto-Kill, Auto-Reblock) and **permission / action errors** with time-window deduplication and type filters. |

---

## Safety by design

- **Visible yet protected `[SYSTEM]` items:** storage, boot, memory, and core Windows drivers remain visible with a red `[SYSTEM]` badge. Automated modes (**Guardian**, **Always Stop**, **Disabled Forever**) **always skip them** silently; manual actions require an explicit critical warning + typed **`CONFIRM`** + `.reg`/`.xml`/`.acl` backup + `audit_trail.jsonl` entry.
- **Zero swallowed errors:** every command (`sc.exe`, `reg.exe`, `schtasks.exe`, `taskkill.exe`, `*ScheduledTask`) checks `$LASTEXITCODE`, re-reads Registry/API/XML state, and surfaces `[ERROR]` with the exact reason (e.g. *Access denied* or protected service).
- **Native single-instance guard:** Win32 Mutex + least-privilege Event prevents duplicate launches and brings the running window to the foreground — even from the system tray — before triggering a second UAC prompt.
- **Honest observational data:** [data/community_observations.json](data/community_observations.json) labels entries strictly as locally observed on a specific build (`observed_no_issue_reported`) with known impact and disclaimer — never as a guarantee across systems.

---

## Technical comparison

| Capability | Nesasio | Generic Scripts / Tweakers |
| :--- | :---: | :---: |
| Live 1s dashboard + persistent discovery history | Yes | No |
| Native ETW per-drive writes (`C:`, `D:`…) & TCP/UDP traffic | Yes | No / Paid |
| Explicit permission error reporting + API/XML task verification | Yes | No |
| `Windows Persistent`, `Disabled Forever` & embedded `Alerts` tab | Yes | No |
| Automatic `.reg` / `.xml` / `.acl` backups, `CONFIRM` & `audit_trail.jsonl` | Yes | Partial / No |
| Single-instance tray app, 100% local, zero `pip` & `SHA256SUMS.txt` | Yes | No |

---

## Installation & quick start

- **Requirements:** 64-bit Windows 10/11 and **Python 3.10+** in `PATH` (zero external `pip` packages). Requires **Administrator (UAC)** for services, `HKLM` Registry, Firewall, NTFS ACLs, and ETW sessions.
- **Official download:** grab the ZIP from [**Releases**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), verify its `SHA256SUMS.txt` hash, extract, and launch **`Nesasio.bat`**.

```cmd
:: Silent launch (requests UAC and prevents duplicate instances)
Nesasio.bat

:: Manual console launch (optional: --guardian)
python -B app\auditor_gui.py
```

---

## FAQ

**Why does `Write Disk` show `-` or `?` for some processes with high `Disk I/O`?**
`Disk I/O` is the cumulative read+write total since the process started, while ETW observes **new writes since Nesasio opened**. `?` means a write occurred on a file handle opened before Nesasio started (no drive letter is guessed).

**Does `Disk Lock (ACL)` block a process from writing anywhere on disk?**
No. It applies native **NTFS (`icacls`)** permissions to a specific file or folder (with a `previous.acl` backup). Sandboxing an entire process across all disks requires a kernel minifilter driver, outside the scope of a pure-Python tool.

**How do I run the test suite?**
```cmd
python -B -m unittest discover -s tests -v
```

---

## Privacy, disclaimer & license

- **External recovery ([RECOVERY.md](RECOVERY.md)):** step-by-step instructions to revert changes from WinRE / Safe Mode without opening Nesasio. No "1-click clean rollback" is promised.
- **Privacy ([PRIVACY.md](PRIVACY.md)):** 100% local execution, zero telemetry, zero automatic crash reports, and **zero user data used for AI training**. Optional GitHub catalog exports sanitize usernames, hostnames, IPs, and local paths.
- **Full changelog ([CHANGELOG.md](CHANGELOG.md)):** detailed notes for every release.
- **Terms & disclaimer ([EULA.md](EULA.md) · [DISCLAIMER.md](DISCLAIMER.md)):** explicit clickwrap gate, typed confirmations (`CONFIRM`), local `audit_trail.jsonl` logging, and strict Windows 10/11 x64 compatibility lock. Free non-commercial open-source (**MIT**, [LICENSE](LICENSE)) with statutory liability savings clause.
- **Security ([SECURITY.md](SECURITY.md)):** GitHub Private Vulnerability Reporting or [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
