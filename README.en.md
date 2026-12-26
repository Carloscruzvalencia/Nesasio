<div align="center">

[Español](README.md) · **English**

<br/>

<img src="assets/banner.png?v=2" alt="Nesasio Banner" width="480" />

# Nesasio
### Windows Services & Scheduled Tasks Auditing

[![Latest Release](https://img.shields.io/github/v/release/Carloscruzvalencia/Nesasio?style=flat-square&color=2563EB&label=Release)](https://github.com/Carloscruzvalencia/Nesasio/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Carloscruzvalencia/Nesasio/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/Carloscruzvalencia/Nesasio/actions/workflows/ci.yml)
[![Python](assets/badges/python.svg)](https://www.python.org/)
[![Windows](assets/badges/windows.svg)](https://microsoft.com)
[![Deps](assets/badges/deps.svg)](#)
[![Engine](assets/badges/api.svg)](#)
[![Privacy](assets/badges/privacy.svg)](PRIVACY.md)
[![License](assets/badges/license.svg)](LICENSE)
[![Cost](assets/badges/cost.svg)](LICENSE)

<br/>

> **Nesasio** is a lightweight, native, 100% local Windows 10/11 tool specialized in inspecting running Windows services and scheduled tasks in real time and removing telemetry, background processes, and bloatware — with zero external dependencies and no opaque binaries.

</div>

---

## Table of Contents

- [Estimated System Impact](#estimated-system-impact)
- [Feature Comparison](#feature-comparison)
- [Installation & Quick Start](#installation--quick-start)
- [Changelog](#changelog)
- [Privacy, Disclaimer & License](#privacy-disclaimer--license)

---

## Estimated System Impact

Typical ranges on a standard Windows 10/11 installation (**actual gains depend on your hardware and installed software**):

| Metric | What you can typically expect |
| :--- | :--- |
| **Background services, tasks & telemetry** | **45 to 75 fewer** background services/tasks (protecting **62 critical Windows services**, with persistent discovery history) |
| **Free RAM / Idle CPU** | **+0.8 GB to +2.5 GB** free RAM · Idle CPU down from 3–8% with spikes to **0–1% steady** |
| **Kernel Handles** | **−25% to −45%** lower kernel handle pressure |
| **Recent change diagnostics** | Instant (**24h / 7-day**) detection of any newly registered service or scheduled task after installing software |
| **Boot time & disk space** | **15% to 35% faster** boot · **2 GB to 20+ GB** reclaimable (temp files, WinSxS, large files & SHA-256 duplicates) |

---

## Feature Comparison

| Key Feature | Nesasio | Generic Scripts / Tools |
| :--- | :---: | :---: |
| **Continuous 1s native Win32 auditing (services, processes, scheduled tasks & Registry policies)** | Yes | No |
| **Persistent discovery history with exact first-seen date & *New (24h / 7 days)* filters** | Yes | No |
| **Telemetry removal + Dual live Guardian Mode (Services/Processes + Tweaks) & Post-Update (`SYSTEM`)** | Yes | No |
| **Per-user (`_xxxxx`) blocking, `TriggerInfo` cleanup, IFEO & *Always Stop (Auto-Kill)*** | Yes | No |
| **Live Performance Monitor + Native System Tray (ETW TCP/UDP network, exact NIC speed via `GetIfTable2`, Disk I/O, Handles, CPU/GPU/RAM)** | Yes | Paid / Partial |
| **1-click Windows Firewall outbound/inbound blocking, CPU priority/affinity & `explorer.exe` rescue** | Yes | Partial |
| **Appx/OneDrive/Win32 uninstaller with leftover cleanup, Winget Updater & deep cleaner (auto/SHA-256/WinSxS)** | Yes | Partial / Paid |
| **Voluntary, privacy-sanitized catalog sharing to GitHub (no usernames, hostnames, IPs, or local paths)** | Yes | No |
| **100% local open-source code, zero `pip` dependencies, zero telemetry & `SHA256SUMS.txt` verification** | Yes | No |

---

> [!WARNING]
> **Advanced tool — Real risk of Windows damage.** Nesasio modifies Windows services, Registry keys, scheduled tasks, Firewall rules, and processes. Disabling the wrong components can cause **BSODs or boot failure** (`INACCESSIBLE_BOOT_DEVICE` `0x7B`), break **Microsoft Store / Xbox / `wt.exe` / VS Code or Antigravity integrated terminals** (`0xC0EA0001`), or break networking, audio, or hardware devices.
> **Before applying any change, create a full backup of your important files and a Windows System Restore Point.** The automatic **`[SYSTEM]` shield** protects kernel drivers, boot-start services, and critical hardware entries, but **does not replace a backup**.

---

## Installation & Quick Start

- **Requirements**: Windows 10/11 (64-bit) and **Python 3.10+** in `PATH` (zero external `pip` packages).
- **Direct download**: grab **`Nesasio-v2.0.0.zip`** from [**Releases (v2.0.0)**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), optionally verify `SHA256SUMS.txt`, extract, and double-click **`Nesasio.bat`**.

```cmd
:: Silent launch (no console window)
Nesasio.bat

:: Manual launch from terminal (optional: --guardian)
python -B app\auditor_gui.py
```

> On first launch, a reinforced risk warning (with a direct button to create a System Restore Point) and a legal disclaimer are shown. If declined, the application exits immediately.

---

## Changelog

See the full release history in **[CHANGELOG.md](CHANGELOG.md)** (`v1.0.0` → `v2.0.0`).

---

## Privacy, Disclaimer & License

- **Privacy & Honesty ([PRIVACY.md](PRIVACY.md))**: 100% local execution, zero telemetry, zero analytics, and **zero user data extracted or used for AI training**.
- **Disclaimer ([DISCLAIMER.md](DISCLAIMER.md))**: this tool modifies Windows services, Registry keys, scheduled tasks, Firewall rules, and processes at your own risk. Always create a System Restore Point before applying changes.
- **Security ([SECURITY.md](SECURITY.md))**: GitHub Private Vulnerability Reporting enabled, or contact [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
- **License**: free and open-source under the **MIT License** ([LICENSE](LICENSE)).
