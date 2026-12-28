# Additional Release of Liability & System Modification Disclaimer (Relevo Expreso de Responsabilidad)

> **PELIGRO / DANGER — ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO. ÚSALA BAJO TU PROPIO RIESGO.**
> **THIS SOFTWARE CAN DAMAGE, CORRUPT, OR RENDER YOUR DEVICE UNBOOTABLE. USE IT ENTIRELY AT YOUR OWN RISK.**
> Do NOT proceed without a full backup of your personal files and a Windows System Restore Point.

1. **ASSUMPTION OF RISK (ASUNCIÓN TOTAL DE RIESGO)**
   This Software performs low-level administrative operations on Microsoft Windows, including modifying or disabling system services, Windows Registry keys, scheduled tasks, Firewall rules, installed packages, drivers, power plans, and active processes. By downloading, executing, or modifying this Software, you acknowledge that you do so entirely at your own risk.

2. **COMPLETE RELEASE OF LIABILITY (EXENCIÓN TOTAL DE RESPONSABILIDAD)**
   To the fullest extent permitted by applicable law, the author(s), maintainers, and contributors are expressly released from any legal, civil, financial, or technical liability, claim, demand, or request for compensation arising from:
   - Operating system instability, boot failures, BSODs, or system corruption.
   - Loss of personal files, saved games, configurations, or software licenses.
   - Malfunction of third-party applications, anti-cheat systems, drivers, hardware components, or network/cloud services.
   - Direct, indirect, incidental, special, or consequential damages of any kind resulting from the use or misuse of this Software.

3. **CONCRETE POTENTIAL DAMAGES (EJEMPLOS REALES DE DAÑOS POSIBLES)**
   Improperly disabling services, drivers, or scheduled tasks can result in:
   - **Boot failure / BSOD** (e.g., `INACCESSIBLE_BOOT_DEVICE` `0x7B` / `0xC0000034`) if storage, filesystem, or boot-start components are disabled.
   - **Broken Microsoft Store, Xbox/Game Pass, Windows Terminal (`wt.exe`), or VS Code / Antigravity integrated terminals** (error `0xC0EA0001` / `3236560897`) if `InstallService`, `ClipSVC`, `LicenseManager`, `AppXSvc`, or `StateRepository` are disabled.
   - Loss of network/cloud sync, audio, printing, Windows Hello, hardware control, or peripheral functionality.

4. **MANDATORY BACKUP RECOMMENDATION (RECOMENDACIÓN DE COPIA DE SEGURIDAD)**
   **Before applying any system change, ALWAYS create:**
   - A **full backup** of your important personal files, projects, and critical data on an external drive or cloud storage.
   - A **Windows System Restore Point** (`SystemPropertiesProtection.exe`).

   Although Nesasio includes an automatic **`[SYSTEM]` shield** that protects kernel drivers, boot-start services, and hardware-critical entries (keeping them visible while blocking destructive actions), **no safeguard can guarantee zero risk or replace a backup**. If you do not accept these terms in full, do not use this Software.
