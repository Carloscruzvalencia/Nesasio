# Changelog

Todos los cambios relevantes de **Nesasio** se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

---

## [Unreleased]

---

## [2.4.0] — 2027-01-02

### Añadido
- **Escritura en disco por unidad (`C:`, `D:`…) vía ETW** (`app/disk_etw.py`, `app/performance_panel.py`): usa `Microsoft-Windows-Kernel-File` (`FILENAME | FILEIO | CREATE | WRITE | CREATE_NEW_FILE`) y `QueryDosDeviceW` para mostrar qué unidad escribe cada proceso, búsqueda por letra, desglose al pasar el ratón y `?` en escrituras sobre handles abiertos antes de iniciar.
- **Pestaña embebida `Notificaciones`** (`app/notifications_panel.py`): integrada junto a `Rendimiento | Auditoría | Tareas` con contador ámbar en vivo de reactivaciones, intentos de inicio (Guardián / Auto-Kill / Auto-Rebloqueo) y errores de permisos, con deduplicación temporal y filtros por tipo.
- **`Persistentes de Windows` y `Deshabilitar para siempre`** (`app/auditor_gui.py`, `app/tasks_panel.py`, `app/audit_engine.py`, `app/i18n.py`): menú contextual y filtros para marcar elementos persistentes con nota de investigación y auto-rebloquear servicios/tareas/IFEO en segundo plano (omitiendo siempre `[SYSTEM]`), con auto-marca tras 3 bucles.
- **Doble verificación de tareas** (`app/tasks_engine.py`, `app/tasks_panel.py`): botón/menú `Verificar` y post-check automático al deshabilitar (API `Get-ScheduledTask` + XML `<Enabled>` + integridad `TaskCache` + proceso vivo).
- **Detector de inactividad de red (≥ 5 días)** + selección múltiple y botón **`Bloquear red (Env+Rec)`** en `Rendimiento`.
- **Bloqueo de disco nativo NTFS/ACL (`Bloq. disco (ACL)`)** (`app/disk_acl_guard.py`): aplica permisos `icacls` sobre archivos/carpetas con backup `previous.acl`.
- **Instancia única nativa en Windows** (`app/single_instance.py`): Mutex + Evento Win32 de mínimo privilegio que evita duplicados y trae al frente la ventana ya abierta (incluso desde la bandeja) antes de pedir un segundo UAC.
- **Observaciones comunitarias neutrales** (`data/community_observations.json`): etiqueta estrictamente `observed_no_issue_reported` con build de Windows, impacto conocido y aviso legal.
- **Documentación y capturas actualizadas** (`README.md`, `README.en.md`, `assets/screenshots/*.png` con redacción opaca de privacidad).

### Cambiado
- **Escudo `[SYSTEM]` transparente con confirmación explícita**: sustituidos los bloqueos rígidos manuales en servicios/tareas/rutas protegidas por aviso crítico específico + escribir `CONFIRMAR`/`CONFIRM` + backup previo + evento `critical_override_accepted` en `audit_trail.jsonl`. `Guardián`, `Siempre detener` y `Deshabilitar para siempre` siguen omitiendo `[SYSTEM]` automáticamente.
- **Reporte explícito de errores `[ERROR]`**: todos los comandos de servicios, tareas, procesos y políticas comprueban `$LASTEXITCODE`, re-leen el estado real y muestran el motivo exacto (p. ej. *Acceso denegado*).

### Corregido
- Parches blancos persistentes al mover el ratón en `Rendimiento` (importación faltante de `ELEVATED` en `performance_panel.py` + cierre de tooltip en clic/rueda/`FocusOut`).
- Sincronización de arranque de `ProcessTrace` y método `flush()` (`EVENT_TRACE_CONTROL_FLUSH`) en `app/net_etw.py` para corregir la prueba ETW en CI.
- `SyntaxWarning` de docstring `r"""` en `app/disk_etw.py` bajo Python 3.14.

### Tests
- Suite ampliada a **53 pruebas** (`test_disk_etw.py`, `test_disk_acl_guard.py`, `test_notifications_and_verification.py`, `test_persistent_and_disabled_forever.py`, `test_single_instance.py`), verificadas en Python 3.11.9 y Python 3.14.10.

---

## [2.3.0] — 2026-12-28

### Añadido
- **Nueva pestaña `Tareas`** (`app/tasks_engine.py`, `app/tasks_panel.py`):
  - Metadatos completos de cada tarea programada: carpeta, estado, autor/cuenta/`Highest`, fecha de creación (XML), desencadenadores legibles, próxima/última ejecución, resultado traducido (`0x0`, `0x80070005`, etc.), acción exacta, ruta ejecutable resuelta y firma digital Authenticode + catálogos `.cat`.
  - Cruce forense con `TaskCache\Tree` (detecta tareas ocultas sin valor `SD` — técnica Tarrask) y XMLs huérfanos en `C:\Windows\System32\Tasks`.
  - Filtros por carpeta real, terceros (no Microsoft), ocultas/anomalías, sin firma/ausentes, privilegio `Highest` y blindadas `[SYSTEM]`.
  - **Inspector / XML** completo (copiable + botón *Abrir ubicación*) y acciones seguras (`Ejecutar`, `Habilitar`, `Deshabilitar`, `Eliminar` con backup XML automático + confirmación escrita `CONFIRMAR`/`CONFIRM`).
- **Descubrimiento por fuerza bruta (`Escaneo total`)** (`app/brute_discovery.py`):
  - Cruza SCM (`EnumServicesStatusExW`) vs. Registro directo (`HKLM\SYSTEM\CurrentControlSet\Services\*`) distinguiendo plantillas per-user (`Type & 0x40`) de servicios/drivers ocultos de SCM.
  - Escanea `Run`/`RunOnce`/`RunOnceEx`/`Policies` (`HKLM`+`HKCU`, `x64`+`WOW6432Node`), carpetas de Inicio, `IFEO\*\Debugger`, `AppInit_DLLs`, `Winlogon`, `BootExecute`, `LSA Packages` (blindados `[SYSTEM]`) y suscripciones permanentes WMI (`root\subscription`).
  - Nuevos filtros en Auditoría: *Persistencia / Ocultos (ASEP)* y *Solo ocultos / anomalías*.

### Corregido
- Salida UTF-8 explícita (`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8` + `encoding="utf-8", errors="replace"`) en consultas PowerShell/`schtasks` para evitar `UnicodeDecodeError` en Windows PowerShell 5.1.
- Comparación insensible a mayúsculas en `Winlogon` (`Userinit` / `Shell`) eliminando falsos positivos.

### Tests
- Suite ampliada a **39 pruebas** (`test_brute_discovery.py`, `test_tasks_engine.py`), verificadas en Python 3.11.9 y Python 3.14.10.

---

## [2.2.0] — 2026-12-28

### Cambiado
- **Enfoque láser en 2 pestañas (`Rendimiento` y `Auditoría`)**:
  - Eliminadas las pestañas y módulos `Tweaks`, `Apps` y `Limpieza` (`app/tweaks_apps_panel.py`, `app/cleaner_panel.py`, `app/software_cleaner_panel.py`).
  - Recortado `app/catalogs.py` de `620` a `340` líneas (eliminados `APPX_CATALOG`, `TWEAKS_CATALOG`, `is_appx_installed` y `check_tweak_applied`).
  - Actualizados `EULA.md`, `DISCLAIMER.md`, `PRIVACY.md`, `RECOVERY.md`, `README.md`, `README.en.md`, `docs/index.html`, `app/panels.py` y `app/i18n.py` para reflejar únicamente el alcance real (sin desinstaladores, limpieza masiva, HVCI, Winget ni tareas programadas de limpieza/reapply).
- **Cabecera compacta en una sola línea**: eliminado el bloque superior `[logo] Nesasio`; las pestañas (`Rendimiento`, `Auditoría`) y los contadores (`vigilados`, `activos`, `inicios`, cronómetro, `Inicio Windows`, `Guía rápida`) comparten ahora una única barra superior.
- **Columna `Descubierto` con fecha y hora fija**: ahora muestra `dd/mm/YYYY HH:MM` sin `"Base · "` ni cálculo relativo `"Hace Xm/Xh/Xd"` (mantiene `NUEVO · ` para elementos recientes `< 7` días).

### Corregido
- **Contraste de botones deshabilitados y `Ver detalle`**: los botones en `state="disabled"` ahora usan fondo oscuro apagado (`#1A1E26`) y texto legible (`#6B7280`) en lugar de conservar `#2563EB`; al habilitarse restauran su color original (`_set_btn_state`). El botón `Ver detalle` del banner `[SYSTEM]` ahora usa `#4B1D24` con texto blanco y borde rojo.

### Tests
- Suite `34/34` `OK` verificada en Python 3.11.9 y Python 3.14.10.

---

## [2.1.1] — 2026-12-28

### Añadido
- **Control estricto de compatibilidad** (`check_os_compatibility()` en `app/safety_guard.py`): bloquea el arranque fuera de Windows 10/11 (build 10240+) de 64 bits y Python 3.10+.
- **Registro local de trazabilidad (`app/logs/audit_trail.jsonl`)** append-only (rotación 2 MB, gitignored): registra aceptación/rechazo *clickwrap*, confirmaciones `CONFIRMAR`/`CONFIRM`, backups `.reg`, bloqueos `[SYSTEM]`, incompatibilidad de entorno, acciones de limpieza/tweaks y resultado real (`action_finished`).
- **Guía de recuperación externa bilingüe (`RECOVERY.md`)**: pasos para revertir desde WinRE/Modo Seguro sin abrir Nesasio.
- **Accesos directos en la ventana *Registro***: botones **Abrir backups**, **Abrir audit_trail** y **Restaurar .reg…**.
- **Blindaje y backup en `optimize_system.ps1`**, validación de variables vacías en `cleaner_panel.py`, `CONFIRMAR` + `.reg` backup en restos (`software_cleaner_panel.py`), envío a **Papelera** para archivos grandes/duplicados y backups `.reg` automáticos antes de tweaks críticos (`tweaks_apps_panel.py`).
- **Cumplimiento legal UE/España ampliado** (`EULA.md`, `DISCLAIMER.md`, `PRIVACY.md` bilingüe, `README.md`, `README.en.md`, `docs/index.html`): Directiva UE 2024/2853 + CRA UE 2024/2847 (exención OSS no comercial), `+18` y *usuarios avanzados/sysadmins*, garantía del fabricante, política voluntaria de actualizaciones, respeto del fuero del consumidor, cero binarios de terceros y lectura local en memoria de IPs (ETW).

### Cambiado
- **Redacción técnica exacta**: sustituida la expresión imprecisa *"dañar el kernel"* por la descripción real de los cambios (servicios, Registro `HKLM`, privilegios de Administrador/`SYSTEM`, políticas de seguridad/HVCI, integridad de código y archivos) y sus riesgos reales (pantallas azules, fallos de arranque, pérdida de datos).
- **CI completo**: `.github/workflows/ci.yml` ahora ejecuta la suite entera (`python -B -m unittest discover -s tests -v`, **34 pruebas**).
- Completadas traducciones al inglés en `open_net_sac_panel`, `cleaner_panel.py`, `software_cleaner_panel.py` y `tweaks_apps_panel.py`.

---

## [2.1.0] — 2026-12-28

### Añadido
- **Seguridad por diseño y cumplimiento legal España / UE** (`app/safety_guard.py`, `EULA.md`, `DISCLAIMER.md`):
  - **Confirmación escrita (`CONFIRMAR` / `CONFIRM`)** con aviso contextual y acceso directo a *Punto de restauración* en acciones destructivas o críticas: eliminar servicios/Registro, ejecutar `optimize_system.ps1`, forzar borrado `.cip`, deshabilitar `>= 5` servicios en lote, tweaks `CAUTION` y desinstalación de `>= 3` apps o paquetes críticos (Edge / OneDrive).
  - **Copias de seguridad locales automáticas `.reg` + `manifest.json`** en `app/backups/` (retención de 30 backups, ignorado en `.gitignore`) antes de modificar servicios o políticas críticas.
  - **Validación estricta de entradas** (`is_safe_service_name`, `is_safe_reg_path`) y re-consentimiento *clickwrap* real (`terms_accepted_v4`, casilla vacía por defecto).
  - **Limitación de responsabilidad conforme a TRLGDCU / LCGC / Código Civil**: cláusula de salvaguarda que excluye daños indirectos/lucro cesante sin limitar dolo, negligencia grave, daños personales, muerte ni derechos irrenunciables del consumidor.
- **Detección automática de idioma (`es` / `en`)** (`app/i18n.py`): detecta el idioma real de la interfaz de Windows (`GetUserDefaultUILanguage()`), con override opcional `NESASIO_LANG`, localizando el aviso legal/EULA, privacidad, barra de estado, filtros, menús contextuales, diálogos de blindaje `[SYSTEM]`, Inspector de Procesos y buscador de DLLs.
- **UAC obligatorio en cada inicio**: `Nesasio.bat` fuerza elevación con `Start-Process -Verb RunAs` y `require_admin_or_relaunch()` cierra la app con error localizado si se cancela el UAC (corregido el fallo que permitía continuar sin Administrador).
- **Blindaje `[SYSTEM]` para drivers y hardware crítico** (`app/shield_rules.py`): mantiene visibles todos los drivers de kernel, sistema de archivos (`Type` 1/2/8), arranque (`Start` 0/1), binarios `.sys`, procesos PPL/Defender y coincidencias por diccionario de hardware crítico (disco/NVMe/RAM/kernel/CPU/placa/USB/GPU/red/seguridad), con icono PNG **escudo rojo `SYSTEM`**, banner de aviso, detalle técnico y exclusión automática en acciones por lote, menú contextual, Guardián y *Siempre detener*.
- **Progreso real en lote y cancelación**: `GlobalStatusBar` funcional (`app/panels.py`) con spinner, barra de progreso, cronómetro, botón *Cancelar* y ventana *Registro* en vivo; ejecución streaming y cancelable en `run_ps_elevated`; helpers `Stop-NesasioService` / `Start-NesasioService` con timeout acotado.
- **Monitor de Rendimiento estilo Process Explorer** (`app/proc_inspect.py`, `app/perf_dialogs.py`, `app/performance_panel.py`): vista *Agrupado ↔ Árbol (PID)*, doble columna de RAM (`Priv. MB` y `WS MB`), `System Idle Process` e `Interrupts & DPCs`, iconos nativos `16×16`, `FileDescription` y `CompanyName`, coloreado semántico por tipo (Servicio, Usuario, UWP/AppContainer, Kernel/PPL, Suspendido), precisión CPU `< 0.01%`, *Inspector de proceso* (cmdline, firma Authenticode + catálogos `.cat`, servicios y DLLs), *Suspender/Reanudar* y *Buscar DLL*.
- **Identidad visual y avisos críticos serios**: emblema calavera ASCII con marco rojo, badge local `Built with | Gemini · Antigravity` (`assets/badges/built-with.svg`) y banners centrados en kernel, cadena de arranque y pérdida de datos.

### Corregido
- Compatibilidad con **Python 3.11** en `app/win_api.py` (extraída expresión con `\` fuera del f-string).
- Eliminada contención de `self.lock` en `app/auditor_gui.py` durante acciones/escaneos, preservando selección múltiple y scroll al refrescar.
- Corregido el bug invertido de elevación UAC en `app/win_api.py` y el valor del filtro automático en inglés tras descubrir servicios/tareas.

### Tests
- Suite ampliada a **32 pruebas** (`test_i18n_and_uac.py`, `test_safety_guard.py`, `test_shield_rules.py`, `test_batch_and_feedback.py`, `test_proc_inspect_and_tree.py`, `test_discovery_and_share.py`, `test_metrics_live.py`), verificadas en Python 3.11.9 y 3.14.10.

---

## [2.0.0] — 2026-12-18

### Añadido
- **Persistencia histórica de descubrimientos** (`app/discovery_store.py` → `app/nesasio_discovery_history.json`): registra automáticamente la fecha exacta en que Nesasio detecta cada servicio y tarea programada, diferenciando elementos `Base` de elementos `NUEVO` instalados posteriormente.
- **Columna `Descubierto` y nuevos filtros en Auditoría**: *Nuevos (últimas 24h)*, *Nuevos (últimos 7 días)* y *Tareas descubiertas (PC)*, con soporte para habilitar y deshabilitar tareas programadas individuales.
- **Aporte voluntario de catálogo a GitHub** (`app/share_panel.py`): botón *Compartir GitHub* con sanitización estricta de privacidad (elimina usuario, nombre del equipo, dominio, IP, SIDs, rutas locales y sufijos de sesión) y vista previa exacta antes de enviar.
- **Bandeja del sistema nativa y métricas ETW**: icono en el área de notificación con minimizado silencioso, velocidad física exacta vía `GetIfTable2` y buffers ETW ampliados.
- **Seguridad y gobernanza en GitHub**: `SECURITY.md`, `DISCLAIMER.md`, `LICENSE` MIT estándar, `CONTRIBUTING.md`, `CODEOWNERS`, plantillas de Issues/PR, verificación `SHA256SUMS.txt` en Releases y CI en Windows con acciones fijadas por SHA.

### Cambiado
- **Arquitectura modularizada (100/100 en auditoría interna)**: división limpia en módulos cohesivos (`audit_engine.py`, `discovery_store.py`, `share_panel.py`, `cleaner_panel.py`, `tweaks_apps_panel.py`, `win_programs.py`).
- **Identidad simplificada**: renombrado el proyecto y repositorio a **Nesasio** (`Carloscruzvalencia/Nesasio`).
- Sustituido el manejo silencioso de excepciones por registro en `logging` (`nesasio`).

---

## [1.0.0] — 2026-12-01

### Añadido
- Primera versión estable de **Nesasio**: auditoría en vivo cada 1s vía Win32 nativa, eliminación de telemetría, Modo Guardián, Post-Update (`SYSTEM`), monitor de Rendimiento (Red ETW, Disco E/S, Handles, CPU/GPU/RAM), bloqueo en Windows Firewall en 1 clic, Tweaks, desinstalador Appx/Win32 con limpieza de restos, Winget Updater y limpieza profunda (temporales, WinSxS, archivos grandes y duplicados SHA-256).
