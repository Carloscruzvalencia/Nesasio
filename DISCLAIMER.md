# Liability Limitation & System Modification Disclaimer (Aviso de Riesgos y Limitación de Responsabilidad)

> **PELIGRO / DANGER — ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO. ÚSALA BAJO TU PROPIO RIESGO.**
> **THIS SOFTWARE CAN DAMAGE, CORRUPT, OR RENDER YOUR DEVICE UNBOOTABLE. USE IT ENTIRELY AT YOUR OWN RISK.**
> Do NOT proceed without a full backup of your personal files and a Windows System Restore Point.

1. **INFORMED ASSUMPTION OF RISK (ASUNCIÓN INFORMADA DE RIESGO)**
   This Software performs low-level administrative operations on Microsoft Windows, including modifying or disabling system services, Windows Registry keys, scheduled tasks, Firewall rules, installed packages, drivers, power plans, and active processes. By accepting the explicit clickwrap gate and confirming contextual prompts, you acknowledge these risks before executing changes.

2. **LIMITATION OF LIABILITY — SAVINGS CLAUSE (DERECHO ESPAÑOL / UE)**
   To the maximum extent permitted by applicable law (including Spain's TRLGDCU, LCGC, and Civil Code where applicable), the author(s), maintainers, and contributors are not liable for indirect, incidental, special, or consequential damages, loss of profits (*lucro cesante*), or damages caused by **manifest misuse** (bypassing the `[SYSTEM]` shield, ignoring contextual warnings, or modifying source code to force blocked actions), including:
   - Operating system instability, boot failures, BSODs, or system corruption.
   - Loss of personal files, saved data, configurations, or software licenses.
   - Malfunction of third-party applications, drivers, hardware components, or network/cloud services.

   **Non-excludable liability (Cláusula de salvaguarda):** Nothing in this document excludes or limits liability for **willful misconduct (*dolo*), gross negligence (*negligencia grave*), personal injury, or death**, nor restricts **mandatory statutory consumer rights** under applicable law.

3. **CONCRETE POTENTIAL DAMAGES (EJEMPLOS REALES DE DAÑOS POSIBLES)**
   Improperly disabling services, drivers, or scheduled tasks can result in:
   - **Kernel instability, boot chain corruption, or an unbootable system** if storage, filesystem, or boot-start components are altered or disabled.
   - **Loss of core operating system subsystems** (security policies, networking, authentication, driver loading, or system integrity).
   - **Permanent data loss** or malfunction of critical hardware components and installed software.

4. **SAFETY BY DESIGN & MANDATORY BACKUP (SEGURIDAD POR DISEÑO Y COPIA DE SEGURIDAD)**
   Nesasio implements multiple technical safeguards:
   - Explicit **clickwrap** acceptance gate (unchecked box by default).
   - Automatic **`[SYSTEM]` shield** protecting kernel drivers, boot-start services, and hardware-critical entries (keeping them visible while blocking destructive actions).
   - Contextual **typed confirmation** (`CONFIRMAR` / `CONFIRM`) for destructive or bulk high-risk operations.
   - Automatic **local `.reg` backups** saved under `app/backups/` before modifying critical Registry or service definitions.

   **Still, no safeguard guarantees zero risk.** Always maintain:
   - A **full backup** of your important personal files, projects, and critical data on an external drive or cloud storage.
   - A **Windows System Restore Point** (`SystemPropertiesProtection.exe`).
