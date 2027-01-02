<div align="center">

**Español** · [English](README.en.md)

<br/>

<img src="assets/banner.png?v=3" alt="Nesasio Banner" width="480" />

# Nesasio
### Auditoría en vivo de servicios, tareas, procesos y red en Windows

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
> **Exclusivamente para usuarios avanzados o administradores de sistemas.**
> Nesasio gestiona servicios, tareas programadas, procesos, permisos NTFS/ACL, Firewall y políticas de Registro en Windows con privilegios de Administrador y `SYSTEM`. Un cambio indebido puede provocar **fallos de arranque, dejar el sistema inoperativo, pérdida de datos o anular la garantía del fabricante**. **Crea una copia de seguridad y un punto de restauración antes de modificar nada.**

---

## Tabla de Contenidos

- [Qué problema resuelve](#qué-problema-resuelve)
- [Capturas](#capturas)
- [Las 4 pestañas en detalle](#las-4-pestañas-en-detalle)
- [Seguridad por diseño](#seguridad-por-diseño)
- [Comparativa técnica](#comparativa-técnica)
- [Instalación y uso rápido](#instalación-y-uso-rápido)
- [Preguntas frecuentes](#preguntas-frecuentes)
- [Privacidad, responsabilidad y licencia](#privacidad-responsabilidad-y-licencia)

---

## Qué problema resuelve

Windows 10/11 ejecuta decenas de servicios, tareas programadas y agentes en segundo plano que vuelven a activarse tras actualizaciones o sin aviso claro. Los scripts de "debloat" suelen aplicar cambios a ciegas, ocultar errores de permisos y no dejar rastro ni backups.

**Nesasio** sustituye los scripts ciegos por un **panel de control en vivo 100 % local** (Python estándar + Win32/ETW nativo, **cero `pip` externos**) donde ves qué se ejecuta, **en qué disco escribe**, **qué se reactivó solo** y **qué acción falló exactamente por permisos**.

## Impacto Estimado en el Sistema

Rangos orientativos en Windows 10/11 estándar (**dependiendo de tu hardware y programas instalados, la mejora puede ser mayor o menor**):

| Métrica | Qué puedes esperar habitualmente |
| :--- | :--- |
| **Servicios, tareas y telemetría** | **45 a 75 servicios/tareas menos** en segundo plano (con escudo `[SYSTEM]` y fechas exactas de descubrimiento) |
| **RAM libre / CPU en reposo** | **+0,8 GB a +2,5 GB** de RAM libre · CPU en reposo de 3–8 % con picos a **0–1 % estable** |
| **Identificadores (Handles)** | **−25 % a −45 %** menos carga de identificadores en el kernel |
| **Diagnóstico de cambios recientes** | Detección inmediata (**24 h / 7 días**) de cualquier servicio o tarea nueva registrada tras instalar un programa |
| **Arranque y carga en segundo plano** | Enfoque láser en **4 pestañas**: **Rendimiento**, **Auditoría**, **Tareas** y **Notificaciones** (**53 pruebas automáticas** y `SHA256SUMS.txt`) |

---

## Capturas

| Rendimiento (ETW, red, sin red y escritura por disco) | Auditoría (escaneo total y escudo `[SYSTEM]`) |
| :---: | :---: |
| ![Rendimiento](assets/screenshots/rendimiento.png) | ![Auditoría](assets/screenshots/auditoria.png) |

| Tareas (metadatos, firmas, TaskCache y XML) | Notificaciones en vivo |
| :---: | :---: |
| ![Tareas](assets/screenshots/tareas.png) | ![Notificaciones](assets/screenshots/notificaciones.png) |

---

## Las 4 pestañas en detalle

| Pestaña | Capacidades clave |
| :--- | :--- |
| **Rendimiento** | Red TCP/UDP (QUIC) por PID vía **ETW** (`Microsoft-Windows-Kernel-Network`), acumulados **Hoy/Mes**, velocidad física (`GetIfTable2`), **escritura por unidad de disco (`C:`, `D:`…) vía ETW** (`Microsoft-Windows-Kernel-File`), detector de procesos con **≥ 5 días sin tráfico (`⏱ Xd`)** y tooltip de sugerencia, bloqueo Firewall **Env+Rec en lote**, **bloqueo de disco NTFS/ACL** (`icacls` con backup previo), vista Agrupado / Árbol PID, firmas `.cat`, iconos nativos, Inspector y buscador de DLLs. |
| **Auditoría** | Monitor continuo cada 1 s, **Escaneo total de fuerza bruta** (SCM vs Registro para detectar servicios ocultos y plantillas per-user `0x40`, `TaskCache\Tree`/SD Tarrask, `Run`/`RunOnce`, Startup, `IFEO`, `AppInit_DLLs`, `Winlogon`, `BootExecute`, `LSA`, WMI), marcas **`Persistentes de Windows`** (con nota para investigar bucles), **`Deshabilitar para siempre`** (auto-rebloqueo de servicios/tareas/IFEO, auto-marca tras 3 bucles), **`Siempre detener (Auto-Kill)`**, modo **Guardián**, fechas exactas de descubrimiento y reporte real de errores `[ERROR]` / *Acceso denegado*. |
| **Tareas** | Inventario forense tipo Programador de Tareas: autor, cuenta, privilegio `Highest`, fecha de creación, triggers legibles, próxima/última ejecución, código de resultado traducido, firma digital Authenticode, anomalías `TaskCache`/XML huérfanos, **Inspector XML**, backup XML previo y **doble verificación** (`Verificar` + post-check API y `<Enabled>` en XML tras deshabilitar). |
| **Notificaciones** | Pestaña integrada con contador ámbar en tiempo real: agrupa **reactivaciones**, **intentos de inicio** (Guardián, Auto-Kill, Auto-Rebloqueo) y **errores de permisos / acciones fallidas** con deduplicación temporal y filtros por tipo. |

---

## Seguridad por diseño

- **Escudo `[SYSTEM]` visible pero transparente:** los drivers de almacenamiento, arranque, memoria y servicios críticos siguen visibles con icono rojo `[SYSTEM]`. Las acciones automáticas (**Guardián**, **Siempre detener**, **Deshabilitar para siempre**) los **omiten siempre** en silencio; si el usuario decide actuar manualmente, exige aviso específico + escribir **`CONFIRMAR`** + backup `.reg`/`.xml`/`.acl` previo + registro en `audit_trail.jsonl`.
- **Cero errores silenciados:** cada comando (`sc.exe`, `reg.exe`, `schtasks.exe`, `taskkill.exe`, cmdlets `*ScheduledTask`) comprueba `$LASTEXITCODE`, re-lee el estado real en Registro/API/XML y muestra `[ERROR]` con el motivo exacto (p. ej. *Acceso denegado* o proceso protegido).
- **Instancia única nativa:** guardia Win32 (Mutex + Evento con ACL de mínimo privilegio) que impide ejecuciones duplicadas y trae al frente la ventana ya abierta — incluso si está oculta en la bandeja del sistema — antes de lanzar un segundo UAC.
- **Datos observacionales honestos:** [data/community_observations.json](data/community_observations.json) etiqueta únicamente entradas observadas localmente en una build concreta (`observed_no_issue_reported`) con impacto conocido y aviso legal — nunca garantiza ausencia de fallos en otros equipos.

---

## Comparativa técnica

| Capacidad | Nesasio | Scripts / Tweakers genéricos |
| :--- | :---: | :---: |
| Panel en vivo cada 1 s + historial persistente de descubrimientos | Sí | No |
| Detección de escritura por unidad (`C:`, `D:`…) y tráfico TCP/UDP vía ETW nativo | Sí | No / De pago |
| Reporte explícito de errores de permisos + verificación API/XML de tareas | Sí | No |
| `Persistentes de Windows`, `Deshabilitar para siempre` y pestaña de `Notificaciones` | Sí | No |
| Backups `.reg` / `.xml` / `.acl` automáticos, `CONFIRMAR` y `audit_trail.jsonl` | Sí | Parcial / No |
| Instancia única con bandeja, 100 % local, cero `pip` y `SHA256SUMS.txt` | Sí | No |

---

## Instalación y uso rápido

- **Requisitos:** Windows 10/11 (64 bits) y **Python 3.10+** en `PATH` (cero paquetes `pip` externos). Requiere **Administrador (UAC)** para gestionar servicios, Registro `HKLM`, Firewall, ACLs NTFS y sesiones ETW.
- **Descarga oficial:** obtén el paquete ZIP desde [**Releases**](https://github.com/Carloscruzvalencia/Nesasio/releases/latest), comprueba su hash en `SHA256SUMS.txt`, descomprime y ejecuta **`Nesasio.bat`**.

```cmd
:: Lanzamiento silencioso (solicita UAC y evita instancias duplicadas)
Nesasio.bat

:: Lanzamiento manual desde consola (opcional: --guardian)
python -B app\auditor_gui.py
```

---

## Preguntas frecuentes

**¿Por qué `Esc. disco` muestra `-` o `?` en algunos procesos con `Disco E/S` alto?**
`Disco E/S` es el acumulado histórico de lectura + escritura desde que nació el proceso, mientras que ETW solo observa **escrituras nuevas desde que abres Nesasio**. Si aparece `?`, el proceso sí escribió pero sobre un archivo abierto antes de iniciar Nesasio (no se inventa letra).

**¿El bloqueo de disco (`Bloq. disco (ACL)`) impide a un proceso escribir en todo el disco?**
No. Usa permisos nativos **NTFS (`icacls`)** sobre un archivo o carpeta concreta (con backup `previous.acl`). Aislar un proceso completo en todos los discos requeriría un driver *minifilter* de Windows, fuera del alcance de una app Python sin binarios externos.

**¿Cómo ejecuto la suite de pruebas?**
```cmd
python -B -m unittest discover -s tests -v
```

---

## Privacidad, responsabilidad y licencia

- **Recuperación externa ([RECOVERY.md](RECOVERY.md)):** guía paso a paso para revertir cambios desde WinRE / Modo Seguro sin abrir Nesasio. No se promete reversión «en 1 clic».
- **Privacidad ([PRIVACY.md](PRIVACY.md)):** ejecución 100 % local, cero telemetría, cero *crash reports* automáticos y **cero uso de datos para entrenar IA**. El catálogo opcional para GitHub sanitiza usuario, equipo, IPs y rutas.
- **Historial completo ([CHANGELOG.md](CHANGELOG.md)):** detalle de cada versión publicada.
- **Términos y exención ([EULA.md](EULA.md) · [DISCLAIMER.md](DISCLAIMER.md)):** aceptación expresa (*clickwrap*), confirmaciones escritas (`CONFIRMAR`), trazabilidad local (`audit_trail.jsonl`) y bloqueo estricto fuera de Windows 10/11 x64. Software libre no comercial (**MIT**, [LICENSE](LICENSE)) con limitación de responsabilidad conforme a la ley aplicable.
- **Seguridad ([SECURITY.md](SECURITY.md)):** reporte privado en GitHub o [a2carcruzinfo@gmail.com](mailto:a2carcruzinfo@gmail.com).
