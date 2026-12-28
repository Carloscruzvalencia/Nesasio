<div align="center">

**Español** · [English](README.en.md)

<br/>

<img src="assets/banner.png?v=3" alt="Nesasio Banner" width="480" />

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
[![Built with Gemini · Antigravity](assets/badges/built-with.svg)](#)

</div>

> [!CAUTION]
> **PELIGRO: ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO. ÚSALA BAJO TU PROPIO RIESGO.**
> **Exclusivamente para mayores de 18 años, usuarios avanzados o administradores de sistemas.**
> Nesasio se centra exclusivamente en **Rendimiento** (estilo Process Explorer) y **Auditoría** de servicios, tareas programadas, Firewall y políticas de integridad de código con privilegios de Administrador y `SYSTEM`. Un uso indebido puede provocar **fallos graves de arranque, dejar el sistema operativo inutilizable, provocar pérdida de datos o anular la garantía del fabricante**. **Haz una copia de seguridad completa y crea un punto de restauración antes de tocar nada.**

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
| **Arranque y carga en segundo plano** | Enfoque láser en **3 pestañas**: **Rendimiento** (ETW, Disco E/S, Inspector, DLLs), **Auditoría** (Escaneo total de fuerza bruta, escudo `[SYSTEM]`, backups `.reg`) y **Tareas** (autor, triggers, firma, TaskCache y XML) |

---

## Comparativa de Características

| Funcionalidad / Aspecto Clave | Nesasio | Scripts / Herramientas genéricas |
| :--- | :---: | :---: |
| **Auditoría continua cada 1s vía Win32 nativa (servicios, procesos, tareas programadas y políticas)** | Sí | No |
| **Persistencia de descubrimientos con fecha exacta de alta y filtros *Nuevos (24h / 7 días)*** | Sí | No |
| **Eliminación de telemetría + Doble Modo Guardián en vivo (Servicios/Procesos + Tweaks) y Post-Update (`SYSTEM`)** | Sí | No |
| **Bloqueo per-user (`_xxxxx`), limpieza de `TriggerInfo`, IFEO y *Siempre detener (Auto-Kill)*** | Sí | No |
| **Monitor en vivo + Inspector estilo Process Explorer (Red TCP/UDP vía ETW, velocidad física `GetIfTable2`, Disco E/S, Handles, firmas `.cat`, árbol PID y buscador DLL)** | Sí | De pago / Parcial |
| **Bloqueo de envío/recepción en Windows Firewall en 1 clic, afinidad/prioridad CPU y rescate de `explorer.exe`** | Sí | Parcial |
| **Escudo `[SYSTEM]`, backups `.reg` automáticos, confirmaciones `CONFIRMAR`, registro `audit_trail.jsonl` y guía `RECOVERY.md`** | Sí | No |
| **Aporte voluntario y sanitizado de servicios/tareas a GitHub (catálogo comunitario sin datos privados)** | Sí | No |
| **Código abierto 100 % local, cero dependencias `pip`, sin telemetría y verificación `SHA256SUMS.txt`** | Sí | No |

---

## Instalación y Uso Rápido

- **Requisitos**: Windows 10/11 (64 bits) y **Python 3.10+** en el `PATH` (cero paquetes `pip` externos). Requiere **Administrador (UAC)** porque Windows lo exige para gestionar servicios, Registro `HKLM`, Firewall y ETW.
- **Descarga directa**: baja **`Nesasio-v2.3.0.zip`** desde [**Releases (v2.3.0)**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), verifica `SHA256SUMS.txt`, descomprime y haz doble clic en **`Nesasio.bat`**.

```cmd
:: Lanzamiento silencioso (sin consola)
Nesasio.bat

:: Lanzamiento manual desde terminal (opcional: --guardian)
python -B app\auditor_gui.py
```

> En el primer arranque aparece una advertencia de riesgo reforzada (con botón directo para crear un punto de restauración) y un relevo de responsabilidad obligatorio. Si no se acepta, la aplicación se cierra automáticamente.

---

## Historial de Cambios (Changelog)

Consulta la lista completa de mejoras y versiones en **[CHANGELOG.md](CHANGELOG.md)** (`v1.0.0` → `v2.3.0`).

---

## Privacidad, Responsabilidad y Licencia

- **Recuperación externa ([RECOVERY.md](RECOVERY.md))**: pasos para revertir cambios desde WinRE / Modo Seguro sin abrir Nesasio. No se promete reversión «en 1 clic».
- **Privacidad y Honestidad ([PRIVACY.md](PRIVACY.md))**: ejecución 100 % local, cero telemetría, cero analítica, cero *crash reports* automáticos y **cero extracción o uso de datos para entrenar modelos de IA**.
- **Relevo y EULA ([EULA.md](EULA.md) · [DISCLAIMER.md](DISCLAIMER.md))**: aceptación expresa (*clickwrap* +18), confirmaciones escritas (`CONFIRMAR`), backups locales `.reg`, trazabilidad local (`audit_trail.jsonl`) y bloqueo estricto fuera de Windows 10/11 x64. Software libre no comercial (MIT) con limitación de responsabilidad conforme a la ley aplicable (sin excluir dolo, negligencia grave ni derechos irrenunciables). Verificación oficial vía `SHA256SUMS.txt`.
- **Seguridad ([SECURITY.md](SECURITY.md))**: reporte privado habilitado en GitHub y contacto directo en [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
- **Licencia**: software libre bajo **Licencia MIT** ([LICENSE](LICENSE)).
