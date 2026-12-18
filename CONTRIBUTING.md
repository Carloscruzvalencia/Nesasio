# Cómo contribuir a Nesasio

¡Gracias por tu interés en mejorar **Nesasio — Windows Analyzer**!

## Flujo de ramas
- `develop`: rama principal de desarrollo donde se prueban todas las nuevas funcionalidades y correcciones. Abre siempre tus Pull Requests hacia `develop`.
- `main`: rama estable de producción; solo se actualiza desde `develop` cuando se publica una nueva Release.

## Principios del proyecto
1. **Cero dependencias externas (`pip`):** solo biblioteca estándar de Python 3.10+ y APIs nativas de Windows (`ctypes`, `winreg`, PowerShell/Win32).
2. **Privacidad 100 % local:** nunca añadas telemetría, rastreadores ni conexiones ocultas (ver [PRIVACY.md](PRIVACY.md)).
3. **Código modular y auditable:** mantén cada módulo legible, sin ofuscación y con manejo explícito de errores.

## Antes de abrir un Pull Request
```powershell
python -B -m py_compile app\*.py
python -B tests\test_discovery_and_share.py
```

## Aportar servicios y tareas al catálogo
Puedes usar directamente el botón **Compartir GitHub** desde la pestaña *Auditoría* de Nesasio: genera un JSON sanitizado (sin datos privados) y abre un Issue con la etiqueta `community-catalog`.
