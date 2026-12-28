<div align="center">

[Español](README.md) · **English**

<br/>

<img src="assets/banner.png?v=3" alt="Nesasio Banner" width="480" />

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
[![Built with Gemini · Antigravity](assets/badges/built-with.svg)](#)

</div>

> [!CAUTION]
> **DANGER: THIS APP CAN DAMAGE AND DISABLE YOUR DEVICE. USE IT AT YOUR OWN RISK.**
> **Exclusively for advanced users and system administrators aged 18 or older.**
> Nesasio focuses strictly on **Performance** (Process Explorer-style monitoring) and **Audit** of Windows services, scheduled tasks, Firewall rules, and code integrity policies with Administrator and `SYSTEM` privileges. Misuse can cause **critical boot failures, render the operating system unusable, cause data loss, or void the manufacturer warranty**. **Create a full backup and a System Restore Point before changing anything.**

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
| **Focused footprint** | Laser-focused **3-tab** suite: **Performance** (ETW, Disk I/O, Inspector, DLL finder), **Audit** (brute-force Deep scan, `[SYSTEM]` shield, `.reg` backups) & **Tasks** (author, triggers, signatures, TaskCache & XML) |

---

## Feature Comparison

| Key Feature | Nesasio | Generic Scripts / Tools |
| :--- | :---: | :---: |
| **Continuous 1s native Win32 auditing (services, processes, scheduled tasks & Registry policies)** | Yes | No |
| **Persistent discovery history with exact first-seen date & *New (24h / 7 days)* filters** | Yes | No |
| **Telemetry removal + Dual live Guardian Mode (Services/Processes + Tweaks) & Post-Update (`SYSTEM`)** | Yes | No |
| **Per-user (`_xxxxx`) blocking, `TriggerInfo` cleanup, IFEO & *Always Stop (Auto-Kill)*** | Yes | No |
| **Live Performance Monitor + Process Explorer-style Inspector (ETW TCP/UDP network, exact NIC speed via `GetIfTable2`, Disk I/O, Handles, `.cat` signatures, PID tree & DLL finder)** | Yes | Paid / Partial |
| **1-click Windows Firewall outbound/inbound blocking, CPU priority/affinity & `explorer.exe` rescue** | Yes | Partial |
| **`[SYSTEM]` shield, automatic `.reg` backups, typed `CONFIRM` gates, local `audit_trail.jsonl` & `RECOVERY.md`** | Yes | No |
| **Voluntary, privacy-sanitized catalog sharing to GitHub (no usernames, hostnames, IPs, or local paths)** | Yes | No |
| **100% local open-source code, zero `pip` dependencies, zero telemetry & `SHA256SUMS.txt` verification** | Yes | No |

---

## Installation & Quick Start

- **Requirements**: Windows 10/11 (64-bit) and **Python 3.10+** in `PATH` (zero external `pip` packages). Requires **Administrator (UAC)** because Windows mandates it to manage services, `HKLM` Registry, Firewall, and ETW.
- **Direct download**: grab **`Nesasio-v2.3.0.zip`** from [**Releases (v2.3.0)**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), verify `SHA256SUMS.txt`, extract, and double-click **`Nesasio.bat`**.

```cmd
:: Silent launch (no console window)
Nesasio.bat

:: Manual launch from terminal (optional: --guardian)
python -B app\auditor_gui.py
```

> On first launch, a reinforced risk warning (with a direct button to create a System Restore Point) and a legal disclaimer are shown. If declined, the application exits immediately.

---

## Changelog

See the full release history in **[CHANGELOG.md](CHANGELOG.md)** (`v1.0.0` → `v2.3.0`).

---

## Privacy, Disclaimer & License

- **External Recovery ([RECOVERY.md](RECOVERY.md))**: step-by-step recovery from WinRE / Safe Mode without opening Nesasio. No "1-click clean rollback" is promised.
- **Privacy & Honesty ([PRIVACY.md](PRIVACY.md))**: 100% local execution, zero telemetry, zero analytics, zero automatic crash reports, and **zero user data extracted or used for AI training**.
- **EULA & Disclaimer ([EULA.md](EULA.md) · [DISCLAIMER.md](DISCLAIMER.md))**: explicit 18+ clickwrap acceptance, typed confirmation (`CONFIRM`), local `.reg` backups, local audit trail (`audit_trail.jsonl`), and strict Windows 10/11 x64 environment lock. Free non-commercial open-source software (MIT) with statutory liability savings clause. Verify official downloads with `SHA256SUMS.txt`.
- **Security ([SECURITY.md](SECURITY.md))**: GitHub Private Vulnerability Reporting enabled, or contact [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
- **License**: free and open-source under the **MIT License** ([LICENSE](LICENSE)).
