# Liability Limitation & System Modification Disclaimer (Aviso de Riesgos y Limitación de Responsabilidad)

> **PELIGRO / DANGER — ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO. ÚSALA BAJO TU PROPIO RIESGO.**
> **THIS SOFTWARE CAN DAMAGE, CORRUPT, OR RENDER YOUR DEVICE UNBOOTABLE. USE IT ENTIRELY AT YOUR OWN RISK.**
> **Exclusivamente para mayores de 18 años, usuarios avanzados o administradores de sistemas. / 18+ advanced users & sysadmins only.**

1. **NON-COMMERCIAL OPEN-SOURCE STATUS (DIRECTIVA UE 2024/2853 & CRA 2024/2847)**
   Nesasio is free, open-source software (MIT License) developed and distributed outside any commercial activity (no ads, subscriptions, or paid licensing). It bundles **zero third-party binaries or drivers**. Download exclusively from official GitHub Releases and verify `SHA256SUMS.txt`.

2. **INTENDED AUDIENCE, AGE LIMIT (18+) & BINDING DESCRIPTIONS**
   Intended **exclusively for advanced users and system administrators aged 18 or older** (or legal majority). Not for minors or general/non-technical users. Documentation and README files describe technical features only and do not represent a promise of risk-free or universally compatible operation.

3. **MANUFACTURER WARRANTY & SYSTEM RISK (GARANTÍA DEL FABRICANTE Y RIESGOS)**
   Nesasio focuses strictly on **Performance** monitoring and **Audit** of Windows services, scheduled tasks, Firewall rules, and code integrity policies with Administrator and `SYSTEM` privileges (no app uninstallers, bulk file cleaners, or HVCI/system tweaks). Misuse can cause **critical boot failures (BSOD), loss of OS access, failure of core subsystems, or data loss**, and may **void the official manufacturer warranty** on your computer or hardware components.

4. **LIMITATION OF LIABILITY — SAVINGS CLAUSE (DERECHO ESPAÑOL / UE)**
   To the maximum extent permitted by applicable law (including Spain's TRLGDCU, LCGC, and Civil Code where applicable), author(s) and contributors are not liable for indirect, incidental, special, or consequential damages, loss of profits (*lucro cesante*), or damages caused by **manifest misuse** (bypassing the `[SYSTEM]` shield, ignoring contextual warnings, or modifying source code to force blocked actions).

   **Non-excludable liability (Cláusula de salvaguarda):** Nothing herein excludes or limits liability for **willful misconduct (*dolo*), gross negligence (*negligencia grave*), personal injury, or death**, nor restricts **mandatory statutory consumer rights** or a consumer's legal right to bring claims before the courts of their own domicile under EU/national law.

5. **UPDATES POLICY (POLÍTICA DE ACTUALIZACIONES)**
   Updates are released voluntarily on a best-effort open-source basis, with no commercial SLA or conformity guarantee across future OS upgrades. Always review `CHANGELOG.md` and maintain backups before updating.

6. **SAFETY BY DESIGN, LOCAL AUDIT TRAIL & BACKUPS**
   - Explicit **clickwrap** acceptance gate (unchecked box by default, 18+ & advanced user declaration).
   - Automatic **`[SYSTEM]` shield** protecting kernel drivers, boot-start services, and hardware-critical entries.
   - Contextual **typed confirmation** (`CONFIRMAR` / `CONFIRM`) for destructive or bulk high-risk operations.
   - Automatic **local `.reg` backups** under `app/backups/` before modifying critical Registry or service definitions.
   - **Local append-only audit trail** (`app/logs/audit_trail.jsonl`, never uploaded) recording timestamp, app/OS/Python version, confirmations, backups, and shielded blocks for technical traceability.

   - **Strict environment lock:** Execution is automatically blocked outside 64-bit Windows 10/11 and Python 3.10+.
   - **External recovery guide:** No "1-click clean rollback" is promised; if Windows becomes unstable, follow **[RECOVERY.md](RECOVERY.md)** (WinRE / Safe Mode / `.reg` import / `audit_trail.jsonl`).

   **No safeguard eliminates all risk.** Always maintain a **full external backup** and a **Windows System Restore Point** (`SystemPropertiesProtection.exe`).
