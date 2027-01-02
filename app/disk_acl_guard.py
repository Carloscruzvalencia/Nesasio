"""Control nativo de permisos NTFS (icacls) para bloquear lectura o escritura en archivos/carpetas concretas.

Nota técnica: Windows no ofrece bloqueo global de disco por proceso sin un driver minifilter en modo kernel;
este módulo usa exclusivamente ACLs NTFS nativas (icacls.exe) con backup previo y blindaje de rutas críticas.
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox

from i18n import tr
from panels import BG, BORDER, ELEVATED, MUTED, OK, SURFACE, TEXT, WARN, make_btn
from safety_guard import confirm_typed_action, prepare_backup_dir, record_audit_event
from win_api import run_ps_elevated

_PROTECTED_EXACT = {
    "c:", "c:\\", "d:", "d:\\", "e:", "e:\\",
}


def is_protected_disk_path(path):
    """Bloquea rutas raíz o carpetas críticas del sistema operativo para evitar dejar Windows inoperable."""
    if not path or not isinstance(path, str):
        return True
    norm = os.path.normpath(os.path.expandvars(path.strip().strip('"'))).lower()
    if len(norm) <= 3 or norm in _PROTECTED_EXACT:
        return True
    if norm.endswith(".sys"):
        return True
    wd = os.path.normpath(os.environ.get("WINDIR", r"C:\Windows")).lower()
    for crit in (
        wd,
        os.path.join(wd, "system32"),
        os.path.join(wd, "syswow64"),
        os.path.join(wd, "winsxs"),
        os.path.join(wd, "system32", "drivers"),
        os.path.join(wd, "boot"),
    ):
        if norm == crit:
            return True
    # Bloquear archivos directos dentro de System32\drivers o System32\config
    if norm.startswith(os.path.join(wd, "system32", "drivers") + "\\") or norm.startswith(os.path.join(wd, "system32", "config") + "\\"):
        return True
    return False


def build_icacls_cmd(target_path, mode, backup_file=""):
    """Construye comando PowerShell elevado con backup ACL previo.

    mode: 'deny_write' | 'deny_read' | 'deny_both' | 'remove_deny'
    """
    norm = os.path.normpath(os.path.expandvars(target_path.strip().strip('"')))
    pe = norm.replace("'", "''")
    lines = []
    if mode != "remove_deny" and backup_file:
        bf = backup_file.replace("'", "''")
        lines.append(f"& icacls.exe '{pe}' /save '{bf}' /c /q 2>$null | Out-Null")
    if mode == "deny_write":
        lines.append(f"& icacls.exe '{pe}' /deny '*S-1-1-0:(W)' /c")
    elif mode == "deny_read":
        lines.append(f"& icacls.exe '{pe}' /deny '*S-1-1-0:(R)' /c")
    elif mode == "deny_both":
        lines.append(f"& icacls.exe '{pe}' /deny '*S-1-1-0:(R,W)' /c")
    elif mode == "remove_deny":
        lines.append(f"& icacls.exe '{pe}' /remove:d '*S-1-1-0' /c")
    else:
        return ""
    lines.append(f"Write-Output '[OK] ACL ({mode}) aplicada: {pe}'")
    return "\n".join(lines)


def open_disk_acl_dialog(root, base_dir, status_bar, initial_path=""):
    """Diálogo compacto para bloquear/desbloquear escritura o lectura NTFS en un archivo o carpeta."""
    win = tk.Toplevel(root)
    win.title(tr("Bloqueo de disco (Permisos NTFS / ACL)", "Disk Access Lock (NTFS / ACL)"))
    win.configure(bg=BG)
    win.geometry("620x300")
    win.resizable(False, False)
    win.transient(root)

    tk.Label(win, text=tr("Bloquear escritura o lectura (archivo / carpeta)", "Block write or read (file / folder)"), bg=BG, fg=TEXT, font=("Segoe UI", 11, "bold"), padx=14, pady=10, anchor="w").pack(fill="x")
    tk.Label(
        win,
        text=tr(
            "Usa permisos NTFS nativos (icacls) con backup ACL previo. Rutas críticas de Windows y drivers .sys están protegidos.\n(No bloquea un proceso entero sobre otros discos: eso requeriría un driver kernel minifilter.)",
            "Uses native NTFS permissions (icacls) with prior ACL backup. Critical Windows paths and .sys drivers are protected.\n(Does not sandbox a whole process across disks: that would require a kernel minifilter driver.)",
        ),
        bg=BG, fg=MUTED, font=("Segoe UI", 8), justify="left", anchor="w", padx=14,
    ).pack(fill="x", pady=(0, 8))

    row_p = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    row_p.pack(fill="x", padx=14, pady=(0, 10))
    path_var = tk.StringVar(value=initial_path if (initial_path and not initial_path.startswith("(")) else "")
    tk.Entry(row_p, textvariable=path_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", font=("Consolas", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
    make_btn(row_p, tr("Archivo…", "File…"), lambda: (p := filedialog.askopenfilename(parent=win)) and path_var.set(p), "neutral", 8, 3, 8).pack(side="left", padx=(0, 4))
    make_btn(row_p, tr("Carpeta…", "Folder…"), lambda: (p := filedialog.askdirectory(parent=win)) and path_var.set(p), "neutral", 8, 3, 8).pack(side="left")

    mode_var = tk.StringVar(value="deny_write")
    box_m = tk.Frame(win, bg=BG, padx=14)
    box_m.pack(fill="x", pady=(0, 10))
    for val, lbl in [
        ("deny_write", tr("Bloquear escritura (W)", "Block write (W)")),
        ("deny_read", tr("Bloquear lectura (R)", "Block read (R)")),
        ("deny_both", tr("Bloquear lectura + escritura", "Block read + write")),
        ("remove_deny", tr("Quitar bloqueo (restaurar)", "Remove lock (restore)")),
    ]:
        tk.Radiobutton(box_m, text=lbl, value=val, variable=mode_var, bg=BG, fg=TEXT, selectcolor=SURFACE, activebackground=BG, activeforeground=TEXT, font=("Segoe UI", 9)).pack(side="left", padx=(0, 10))

    def _apply():
        target = path_var.get().strip().strip('"')
        mode = mode_var.get()
        if not target or not os.path.exists(target):
            messagebox.showwarning(tr("Ruta inválida", "Invalid path"), tr("Selecciona un archivo o carpeta existente.", "Select an existing file or folder."), parent=win)
            return
        is_crit = is_protected_disk_path(target)
        bkp_dir = prepare_backup_dir(base_dir, "disk_acl") if mode != "remove_deny" else ""
        bkp_file = os.path.join(bkp_dir, "previous.acl") if bkp_dir else ""
        if mode != "remove_deny":
            warn_body = (
                tr(
                    "RUTA VITAL DEL SISTEMA / DRIVER (.sys): bloquear lectura o escritura aquí puede impedir arrancar Windows, romper el sistema o inhabilitar el dispositivo.",
                    "VITAL SYSTEM / DRIVER (.sys) PATH: denying read or write here may prevent Windows from booting, break the OS, or disable your device.",
                )
                if is_crit
                else tr(
                    "Bloquear lectura o escritura puede impedir que la app asociada abra o guarde datos hasta quitar el bloqueo.",
                    "Denying read or write may stop the associated app from opening or saving data until unlocked.",
                )
            )
            if not confirm_typed_action(
                win,
                tr("AVISO CRÍTICO [SYSTEM] — Bloqueo NTFS", "CRITICAL WARNING [SYSTEM] — NTFS Lock") if is_crit else tr("Confirmar bloqueo NTFS", "Confirm NTFS lock"),
                tr(f"Aplicar '{mode}' sobre:\n{target}", f"Apply '{mode}' on:\n{target}"),
                warn_body,
                backup_note=tr(f"Backup ACL previo en: {bkp_file}", f"Prior ACL backup at: {bkp_file}"),
            ):
                if is_crit:
                    record_audit_event("shield_cancelled", target=target, detail=f"disk_acl_{mode}", outcome="cancelled", base_dir=base_dir)
                return
            if is_crit:
                record_audit_event("critical_override_accepted", target=target, detail=f"disk_acl_{mode}", outcome="override", base_dir=base_dir)
        cmd = build_icacls_cmd(target, mode, backup_file=bkp_file)
        status_bar.start(tr(f"Aplicando ACL ({mode})", f"Applying ACL ({mode})"))

        def _done(ok, _l):
            record_audit_event("disk_acl", target=target, detail=f"mode={mode}", outcome="ok" if ok else "error", backup_dir=bkp_dir, base_dir=base_dir)
            root.after(0, lambda: status_bar.finish(ok, tr(f"ACL ({mode}) aplicada", f"ACL ({mode}) applied") if ok else tr("Error al aplicar ACL", "ACL error")))

        run_ps_elevated(cmd, visible=False, cwd=base_dir, on_done=_done)
        win.destroy()

    ftr = tk.Frame(win, bg=SURFACE, padx=14, pady=10)
    ftr.pack(side="bottom", fill="x")
    make_btn(ftr, tr("Cancelar", "Cancel"), win.destroy, "neutral", 12, 4, 9).pack(side="left")
    make_btn(ftr, tr("Aplicar", "Apply"), _apply, "primary", 14, 4, 9).pack(side="right")
