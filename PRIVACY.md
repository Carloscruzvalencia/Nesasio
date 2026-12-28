# Acuerdo de Honestidad, Transparencia y Privacidad / Privacy & Honesty Pledge

---

## Español

**Nesasio** se rige por un compromiso estricto de honestidad y respeto absoluto por la privacidad del usuario:

### 1. Cero recopilación de datos
- Esta aplicación **NO recopila, almacena remotamente, vende ni comparte** ningún dato personal, identificador de equipo, dirección IP, lista de procesos, configuración, log ni métrica de uso.
- No incluye telemetría propia, analítica, rastreadores, publicidad, *crash reports* automáticos ni SDKs de terceros.
- **Nota técnica (red en vivo):** para mostrar las conexiones activas en la pestaña *Rendimiento*, Nesasio lee direcciones IP locales/remotas mediante APIs nativas (`GetExtendedTcpTable` / ETW) **únicamente en memoria local**. Nunca se transmiten ni se envían a ningún servidor.

### 2. Cero entrenamiento de IA / Machine Learning
- **Ningún dato del usuario** se extrae, envía ni utiliza para entrenar modelos de inteligencia artificial o aprendizaje automático.

### 3. Ejecución 100 % local y auditable
- Todo el código fuente se entrega en texto plano legible (`.py`, `.ps1`, `.bat`), sin ofuscación, sin binarios/drivers de terceros empaquetados y sin dependencias externas `pip`.
- La configuración (`app/nesasio_config.json`), el historial de descubrimiento (`app/nesasio_discovery_history.json`), el historial de red (`app/nesasio_net_history.json`), los respaldos locales de Registro (`app/backups/`), el registro local de trazabilidad (`app/logs/audit_trail.jsonl`) y los scripts programados opcionales (`app/auto_cleanup.ps1`, `app/reapply_telemetry.ps1`) se guardan exclusivamente en tu disco local y están excluidos de Git mediante `.gitignore`.

### 4. Justificación de permisos de Administrador (UAC)
- Nesasio exige privilegios de Administrador exclusivamente porque Windows los requiere para gestionar servicios, claves de Registro `HKLM`, reglas de Firewall, tareas programadas y trazas ETW locales.

### 5. Conexiones de red estrictamente explícitas
Nesasio **nunca se conecta a servidores propios ni realiza conexiones ocultas en segundo plano**. Las únicas conexiones salientes ocurren cuando tú las solicitas explícitamente:
- **Catálogo oficial de Windows Update** (al pulsar *Buscar/Instalar actualizaciones de drivers*).
- **Winget / Chocolatey** (al pulsar *Buscar/Actualizar software o drivers*).
- **Comprobación manual de conectividad HTTPS (puerto 443)** en el panel *Red y Seguridad*.
- **Aporte voluntario de catálogo a GitHub** (solo al pulsar *Compartir GitHub* y confirmar tras revisar la vista previa sanitizada, que excluye usuario, equipo, IP, rutas locales y SIDs).

---

## English

**Nesasio** follows a strict commitment to honesty and user privacy:

### 1. Zero data collection
- Does **NOT collect, remotely store, sell, or share** personal data, host identifiers, IP addresses, process lists, configs, logs, or usage metrics.
- Zero telemetry, analytics, trackers, ads, automatic crash reports, or third-party SDKs.
- **Technical note (live network):** to display active connections in the *Performance* tab, Nesasio reads local/remote IP addresses via native Windows APIs (`GetExtendedTcpTable` / ETW) **exclusively in local memory**. They are never transmitted anywhere.

### 2. Zero AI / ML training
- **No user data** is ever extracted, sent, or used to train AI or machine learning models.

### 3. 100% local & auditable
- Plain-text source code (`.py`, `.ps1`, `.bat`), no obfuscation, zero bundled third-party binaries/drivers, and zero external `pip` dependencies.
- Local configs, discovery/network histories, `.reg` backups (`app/backups/`), traceability log (`app/logs/audit_trail.jsonl`), and optional scheduled scripts remain solely on your PC and are gitignored.

### 4. Why Administrator privileges (UAC) are required
- Windows requires elevation to manage services, `HKLM` Registry keys, Firewall rules, scheduled tasks, and local ETW network sessions.

### 5. Explicit outbound connections only
Outbound requests happen **only** when triggered manually by you: Windows Update, Winget/Chocolatey, manual HTTPS port 443 check, or voluntary sanitized GitHub catalog sharing.
