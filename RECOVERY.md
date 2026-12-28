# Guía de Recuperación Externa / External Recovery Guide

> Si Windows quedó inestable, sin red o no arranca correctamente **y no puedes abrir Nesasio**, sigue estos pasos desde fuera de la aplicación.
> If Windows is unstable, offline, or fails to boot **and you cannot open Nesasio**, follow these steps externally.

---

## Español

### 1. Entrar en el Entorno de Recuperación (WinRE) o Modo Seguro
1. Si Windows no arranca tras 2–3 intentos, entra automáticamente en **Reparación automática → Opciones avanzadas**.
2. También puedes pulsar **Shift + Reiniciar** desde la pantalla de inicio de sesión → **Solucionar problemas → Opciones avanzadas**.
3. Opciones recomendadas:
   - **Restaurar sistema** (usa un Punto de restauración previo creado antes de modificar nada).
   - **Configuración de inicio → Reiniciar → 4 (Modo seguro)** o **5 (Modo seguro con funciones de red)**.
   - **Símbolo del sistema** (para ejecutar los comandos siguientes).

### 2. Consultar el registro local de trazabilidad (`audit_trail.jsonl`)
Desde Símbolo del sistema o Bloc de notas, revisa las últimas acciones realizadas por Nesasio:
```cmd
type "<ruta_nesasio>\app\logs\audit_trail.jsonl"
```
Cada línea incluye fecha/hora, versión de Windows, evento (`typed_confirm_accepted`, `backup_created`, `shield_blocked`, etc.) y la carpeta exacta de respaldo (`backup_dir`).

### 3. Restaurar copias automáticas de Registro (`.reg`)
Antes de modificar claves críticas o eliminar servicios, Nesasio guarda copias locales en `app\backups\<YYYYMMDD_HHMMSS>_<accion>\` junto con `manifest.json`.

Para restaurarlas desde un **Símbolo del sistema como Administrador** (o Modo Seguro):
```cmd
reg.exe import "<ruta_nesasio>\app\backups\<carpeta>\svc_<Servicio>.reg"
reg.exe import "<ruta_nesasio>\app\backups\<carpeta>\reg_1_<Clave>.reg"
```
> En el Entorno de Recuperación (WinRE), la unidad de Windows puede no ser `C:` (usa `dir C:\`, `dir D:\` para localizarla).

### 4. Reactivar un servicio deshabilitado sin abrir Nesasio
```cmd
sc.exe config <NombreServicio> start= demand
sc.exe start <NombreServicio>
```
Si `sc.exe` no responde (por ejemplo en WinRE), puedes cambiar el valor `Start` a `3` (Manual) o `2` (Automático) cargando el hive `SYSTEM` desde `regedit.exe` o con `reg.exe add`.

### 5. Eliminar tareas programadas o reglas de Firewall de Nesasio
```powershell
schtasks.exe /Delete /TN "NesasioAutoStart" /F
schtasks.exe /Delete /TN "NesasioPostUpdateReapply" /F
schtasks.exe /Delete /TN "NesasioAutoCleanup" /F
Get-NetFirewallRule -DisplayName "NesasioBlock_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
```

### 6. Comprobar integridad de archivos descargados (SHA-256)
Antes de ejecutar cualquier versión descargada de GitHub Releases, verifica que coincide con `SHA256SUMS.txt` oficial:
```powershell
Get-FileHash .\Nesasio-v*.zip -Algorithm SHA256
```

---

## English

### 1. Enter Windows Recovery Environment (WinRE) or Safe Mode
1. After 2–3 failed boot attempts, Windows opens **Automatic Repair → Advanced options**.
2. Or hold **Shift + Restart** from the sign-in screen → **Troubleshoot → Advanced options**.
3. Recommended options: **System Restore**, **Startup Settings → Safe Mode**, or **Command Prompt**.

### 2. Inspect the local audit trail (`audit_trail.jsonl`)
```cmd
type "<nesasio_path>\app\logs\audit_trail.jsonl"
```
Each line records timestamp, OS version, event type, confirmation state, and exact `backup_dir`.

### 3. Restore automatic `.reg` backups
Nesasio saves local pre-change backups in `app\backups\<YYYYMMDD_HHMMSS>_<action>\` with a `manifest.json`:
```cmd
reg.exe import "<nesasio_path>\app\backups\<folder>\svc_<Service>.reg"
reg.exe import "<nesasio_path>\app\backups\<folder>\reg_1_<Key>.reg"
```

### 4. Re-enable a disabled service externally
```cmd
sc.exe config <ServiceName> start= demand
sc.exe start <ServiceName>
```

### 5. Remove Nesasio scheduled tasks or Firewall rules
```powershell
schtasks.exe /Delete /TN "NesasioAutoStart" /F
schtasks.exe /Delete /TN "NesasioPostUpdateReapply" /F
schtasks.exe /Delete /TN "NesasioAutoCleanup" /F
Get-NetFirewallRule -DisplayName "NesasioBlock_*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
```

### 6. Verify official release checksums (SHA-256)
Always verify downloaded ZIP files against the official `SHA256SUMS.txt` published in [GitHub Releases](https://github.com/Carloscruzvalencia/Nesasio/releases):
```powershell
Get-FileHash .\Nesasio-v*.zip -Algorithm SHA256
```
