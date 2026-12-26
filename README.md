<div align="center">

**Español** · [English](README.en.md)

<br/>

<img src="assets/banner.png?v=2" alt="Nesasio Banner" width="480" />

# Nesasio
### Auditoría de Servicios y Tareas de Windows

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

> **Nesasio** es una herramienta nativa, ligera y 100 % local especializada en revisar servicios y tareas en ejecución de Windows 10/11 en tiempo real y eliminar telemetría, procesos en segundo plano y bloatware sin dependencias externas ni binarios opacos.

</div>

---

## Tabla de Contenidos

- [Impacto Estimado en el Sistema](#impacto-estimado-en-el-sistema)
- [Comparativa de Características](#comparativa-de-características)
- [Instalación y Uso Rápido](#instalación-y-uso-rápido)
- [Historial de Cambios (Changelog)](#historial-de-cambios-changelog)
- [Privacidad, Responsabilidad y Licencia](#privacidad-responsabilidad-y-licencia)

---

## Impacto Estimado en el Sistema

Rangos orientativos en Windows 10/11 estándar (**dependiendo de tu hardware y programas instalados, la mejora puede ser mayor o menor**):

| Métrica | Qué puedes esperar habitualmente |
| :--- | :--- |
| **Servicios, tareas y telemetría** | **45 a 75 servicios/tareas menos** en segundo plano (con protección de **62 servicios críticos** y persistencia histórica de fechas de descubrimiento) |
| **RAM libre / CPU en reposo** | **+0,8 GB a +2,5 GB** de RAM libre · CPU en reposo de 3–8 % con picos a **0–1 % estable** |
| **Identificadores (Handles)** | **−25 % a −45 %** menos carga de identificadores en el kernel |
| **Diagnóstico de cambios recientes** | Detección inmediata (**24 h / 7 días**) de cualquier servicio o tarea nueva registrada tras instalar un programa |
| **Arranque y espacio en disco** | Arranque **15 % a 35 % más rápido** · **2 GB a 20+ GB** recuperables (temporales, WinSxS, archivos grandes y duplicados SHA-256) |

---

## Comparativa de Características

| Funcionalidad / Aspecto Clave | Nesasio | Scripts / Herramientas genéricas |
| :--- | :---: | :---: |
| **Auditoría continua cada 1s vía Win32 nativa (servicios, procesos, tareas programadas y políticas)** | Sí | No |
| **Persistencia de descubrimientos con fecha exacta de alta y filtros *Nuevos (24h / 7 días)*** | Sí | No |
| **Eliminación de telemetría + Doble Modo Guardián en vivo (Servicios/Procesos + Tweaks) y Post-Update (`SYSTEM`)** | Sí | No |
| **Bloqueo per-user (`_xxxxx`), limpieza de `TriggerInfo`, IFEO y *Siempre detener (Auto-Kill)*** | Sí | No |
| **Monitor en vivo + Bandeja del sistema nativa (Red TCP/UDP vía ETW, velocidad física `GetIfTable2`, Disco E/S, Handles, CPU/GPU/RAM)** | Sí | De pago / Parcial |
| **Bloqueo de envío/recepción en Windows Firewall en 1 clic, afinidad/prioridad CPU y rescate de `explorer.exe`** | Sí | Parcial |
| **Desinstalador Appx/OneDrive/Win32 con limpieza de restos, Actualizador Winget y limpieza profunda (auto/SHA-256/WinSxS)** | Sí | Parcial / De pago |
| **Aporte voluntario y sanitizado de servicios/tareas a GitHub (catálogo comunitario sin datos privados)** | Sí | No |
| **Código abierto 100 % local, cero dependencias `pip`, sin telemetría y verificación `SHA256SUMS.txt`** | Sí | No |

---

> [!WARNING]
> **Uso avanzado — Riesgo real de daños en Windows.** Nesasio modifica servicios, Registro, tareas programadas, Firewall y procesos del sistema. Deshabilitar elementos equivocados puede provocar **pantallazos azules o imposibilidad de arrancar** (`INACCESSIBLE_BOOT_DEVICE` `0x7B`), romper **Microsoft Store / Xbox / `wt.exe` / terminal integrada de VS Code o Antigravity** (`0xC0EA0001`), o causar pérdida de red, audio o periféricos.
> **Antes de aplicar cualquier cambio, realiza una copia de seguridad de tus archivos importantes y crea un Punto de restauración de Windows.** El blindaje automático **`[SYSTEM]`** protege drivers de kernel, arranque y hardware crítico, pero **no sustituye una copia de seguridad**.

---

## Instalación y Uso Rápido

- **Requisitos**: Windows 10/11 (64 bits) y **Python 3.10+** en el `PATH` (cero paquetes `pip` externos).
- **Descarga directa**: baja **`Nesasio-v2.0.0.zip`** desde [**Releases (v2.0.0)**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), verifica opcionalmente `SHA256SUMS.txt`, descomprime y haz doble clic en **`Nesasio.bat`**.

```cmd
:: Lanzamiento silencioso (sin consola)
Nesasio.bat

:: Lanzamiento manual desde terminal (opcional: --guardian)
python -B app\auditor_gui.py
```

> En el primer arranque aparece una advertencia de riesgo reforzada (con botón directo para crear un punto de restauración) y un relevo de responsabilidad obligatorio. Si no se acepta, la aplicación se cierra automáticamente.

---

## Historial de Cambios (Changelog)

Consulta la lista completa de mejoras y versiones en **[CHANGELOG.md](CHANGELOG.md)** (`v1.0.0` → `v2.0.0`).

---

## Privacidad, Responsabilidad y Licencia

- **Privacidad y Honestidad ([PRIVACY.md](PRIVACY.md))**: ejecución 100 % local, cero telemetría, cero analítica y **cero extracción o uso de datos para entrenar modelos de IA**.
- **Relevo de Responsabilidad ([DISCLAIMER.md](DISCLAIMER.md))**: esta herramienta modifica servicios, Registro, tareas programadas, Firewall y procesos de Windows bajo tu exclusiva responsabilidad. Crea siempre un punto de restauración antes de aplicar cambios.
- **Seguridad ([SECURITY.md](SECURITY.md))**: reporte privado habilitado en GitHub y contacto directo en [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
- **Licencia**: software libre bajo **Licencia MIT** ([LICENSE](LICENSE)).
