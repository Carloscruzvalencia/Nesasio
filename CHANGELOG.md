# Changelog

Todos los cambios relevantes de **Nesasio** se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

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
