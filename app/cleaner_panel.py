import os
import re
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox

from i18n import tr
from panels import (
    ACCENT,
    BG,
    BORDER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    ZEBRA_ALT,
    make_btn,
)
from safety_guard import record_audit_event
from win_api import folder_size_bytes, format_bytes, run_ps_elevated

_CLEANER_TASK = "NesasioAutoCleanup"


_SAFE_RM_HELPER = r"""
function Remove-NesasioSafeContents([string]$DirPath, [string]$Filter = "*") {
    if ([string]::IsNullOrWhiteSpace($DirPath)) {
        Write-Output "[AVISO] Ruta vacía omitida por seguridad."
        return
    }
    $resolved = $DirPath.Trim().TrimEnd('\')
    if ($resolved.Length -le 3 -or $resolved -match '^[A-Za-z]:$') {
        Write-Output "[AVISO] Ruta raíz protegida omitida: $resolved"
        return
    }
    if (-not (Test-Path -LiteralPath $resolved)) { return }
    Get-ChildItem -LiteralPath $resolved -Filter $Filter -Force -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}
""".strip()


def _get_cleaner_specs():
    wd = os.environ.get("WINDIR", r"C:\Windows")
    la = os.environ.get("LOCALAPPDATA", "")
    pd = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    return [
        ("temp", tr("Limpiar temporales", "Clean Temporary Files"), tr("Temporales de usuario y Windows\\Temp", "User and Windows\\Temp files"), [(os.environ.get("TEMP", ""), None), (os.path.join(wd, "Temp"), None)],
         "Remove-NesasioSafeContents $env:TEMP; Remove-NesasioSafeContents (Join-Path $env:WINDIR 'Temp')"),
        ("prefetch", tr("Limpiar Prefetch", "Clean Prefetch Files"), tr("Archivos en C:\\Windows\\Prefetch", "Files in C:\\Windows\\Prefetch"), [(os.path.join(wd, "Prefetch"), None)],
         "Remove-NesasioSafeContents (Join-Path $env:WINDIR 'Prefetch')"),
        ("recycle", tr("Vaciar Papelera", "Empty Recycle Bin"), tr("Vacía permanentemente la Papelera", "Permanently empties the Recycle Bin"), [], "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"),
        ("wucache", tr("Caché Windows Update", "Clean Windows Update Cache"), "C:\\Windows\\SoftwareDistribution\\Download", [(os.path.join(wd, "SoftwareDistribution", "Download"), None)],
         ("$r = ((Get-Service wuauserv -ErrorAction SilentlyContinue).Status -eq 'Running'); Stop-Service wuauserv,bits -Force -ErrorAction SilentlyContinue; "
          "Remove-NesasioSafeContents (Join-Path $env:WINDIR 'SoftwareDistribution\\Download'); if ($r) { Start-Service wuauserv -ErrorAction SilentlyContinue }")),
        ("thumbs", tr("Caché de miniaturas", "Clear Thumbnail Cache"), tr("Caché thumbcache_*.db del Explorador", "Explorer thumbcache_*.db cache"), [(os.path.join(la, "Microsoft", "Windows", "Explorer"), "thumbcache_*.db")],
         "Remove-NesasioSafeContents (Join-Path $env:LOCALAPPDATA 'Microsoft\\Windows\\Explorer') 'thumbcache_*.db'"),
        ("wer", tr("Reportes de error", "Clear Error Reports"), tr("Volcados CrashDumps y reportes WER", "CrashDumps and WER reports"), [
            (os.path.join(la, "CrashDumps"), None),
            (os.path.join(pd, "Microsoft", "Windows", "WER", "ReportQueue"), None),
            (os.path.join(pd, "Microsoft", "Windows", "WER", "ReportArchive"), None),
        ], "Remove-NesasioSafeContents (Join-Path $env:LOCALAPPDATA 'CrashDumps'); Remove-NesasioSafeContents (Join-Path $env:ProgramData 'Microsoft\\Windows\\WER\\ReportQueue'); Remove-NesasioSafeContents (Join-Path $env:ProgramData 'Microsoft\\Windows\\WER\\ReportArchive')"),
    ]


def _query_schedule_task():
    try:
        cp = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", _CLEANER_TASK, "/XML"],
            check=False, capture_output=True, text=True, timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if cp.returncode == 0 and cp.stdout:
            m = re.search(r"<DaysInterval>(\d+)</DaysInterval>", cp.stdout)
            return True, (int(m.group(1)) if m else None)
    except (OSError, subprocess.SubprocessError):
        return False, None
    return False, None


def _write_cleanup_task_ps(auto_script, cleaners, days):
    lines = [f"# Nesasio - Limpieza automatica cada {days} dia(s)", "$ErrorActionPreference = 'SilentlyContinue'", _SAFE_RM_HELPER]
    for _cid, title, _desc, _paths, cmd in cleaners:
        lines.extend([f"# {title}", cmd])
    with open(auto_script, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    sp_esc = auto_script.replace("'", "''")
    return (
        f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{sp_esc}\"'\n"
        f"$trigger = New-ScheduledTaskTrigger -Daily -DaysInterval {days} -At 03:00\n"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)\n"
        "$principal = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Highest\n"
        f"Register-ScheduledTask -TaskName '{_CLEANER_TASK}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null\n"
        f"Write-Output '[OK] Limpieza automatica programada cada {days} dia(s)'"
    )


def _build_cleaner_schedule_box(q_tab, win, root, base_dir, status_bar, cleaners):
    auto_script = os.path.join(base_dir, "auto_cleanup.ps1")
    sched_box = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    sched_box.pack(fill="x", padx=12, pady=(0, 8))

    sched_head = tk.Frame(sched_box, bg=SURFACE)
    sched_head.pack(fill="x", pady=(0, 6))
    tk.Label(sched_head, text="Limpieza automática programada", bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
    lbl_sched = tk.Label(sched_head, text="Consultando...", bg=ELEVATED, fg=MUTED, font=("Consolas", 8), padx=8, pady=2)
    lbl_sched.pack(side="right")

    sched_row = tk.Frame(sched_box, bg=SURFACE)
    sched_row.pack(fill="x")
    tk.Label(sched_row, text="Limpiar todo automáticamente cada", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    days_var = tk.StringVar(value="7")
    tk.Spinbox(sched_row, from_=1, to=365, textvariable=days_var, width=4, justify="center", bg=BG, fg=TEXT, insertbackground=TEXT, buttonbackground=ELEVATED, relief="flat", font=("Consolas", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=2)
    tk.Label(sched_row, text="días (en segundo plano)", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(6, 0))

    def query_auto_schedule():
        def worker():
            active, days = _query_schedule_task()

            def _ui():
                if not win.winfo_exists():
                    return
                if active:
                    d_lbl = "1 día" if days == 1 else f"{days or '?'} días"
                    lbl_sched.config(text=f"Activa · cada {d_lbl}", bg="#132620", fg=OK)
                    if days:
                        days_var.set(str(days))
                    btn_disable_sched.config(state="normal")
                else:
                    lbl_sched.config(text="Desactivada", bg=ELEVATED, fg=DIM)
                    btn_disable_sched.config(state="disabled")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def save_auto_schedule():
        try:
            days = int(days_var.get().strip())
            if not 1 <= days <= 365:
                raise ValueError
        except ValueError:
            messagebox.showwarning("Valor no válido", "Introduce un número de días entre 1 y 365.")
            return
        try:
            ps = _write_cleanup_task_ps(auto_script, cleaners, days)
        except OSError as exc:
            messagebox.showerror("Error", f"No se pudo escribir {auto_script}:\n{exc}")
            return
        status_bar.start(f"Programando limpieza automática cada {days} día(s)")
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: (status_bar.finish(ok, f"Limpieza automática activa cada {days} día(s)" if ok else "No se pudo programar la limpieza automática"), win.winfo_exists() and query_auto_schedule())), on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    def disable_auto_schedule():
        ps = f"Unregister-ScheduledTask -TaskName '{_CLEANER_TASK}' -Confirm:$false -ErrorAction SilentlyContinue\nWrite-Output '[OK] Limpieza automatica desactivada'"
        status_bar.start("Desactivando limpieza automática")
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: (status_bar.finish(ok, "Limpieza automática desactivada" if ok else "No se pudo desactivar la tarea"), win.winfo_exists() and query_auto_schedule())))

    btn_disable_sched = make_btn(sched_row, "Desactivar", disable_auto_schedule, "danger", 10, 4, 9, state="disabled")
    btn_disable_sched.pack(side="right", padx=(6, 0))
    make_btn(sched_row, "Guardar programación", save_auto_schedule, "neutral", 10, 4, 9).pack(side="right")
    return query_auto_schedule


def _build_quick_clean_tab(q_tab, win, root, base_dir, status_bar):
    top = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Categorías a limpiar", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(side="left")
    lbl_total = tk.Label(top, text="Calculando...", bg=SURFACE, fg=MUTED, font=("Consolas", 9))
    lbl_total.pack(side="right")

    cleaners = _get_cleaner_specs()
    body = tk.Frame(q_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    body.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    vars_map, size_lbls = {}, {}

    for idx, (cid, title, desc, _paths, cmd) in enumerate(cleaners):
        var = tk.BooleanVar(value=True)
        vars_map[cid] = (var, title, cmd)
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT
        row = tk.Frame(body, bg=rbg, padx=8, pady=6)
        row.pack(fill="x")
        tk.Checkbutton(row, text=title, variable=var, bg=rbg, fg=TEXT, selectcolor=BG, activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9, "bold"), width=28, anchor="w").pack(side="left")
        lbl = tk.Label(row, text="...", bg=rbg, fg=OK, font=("Consolas", 9), width=12, anchor="e")
        lbl.pack(side="left", padx=(4, 14))
        size_lbls[cid] = lbl
        tk.Label(row, text=desc, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(side="left", fill="x", expand=True)

    def calc_sizes():
        status_bar.start("Calculando espacio recuperable")

        def worker():
            grand, per = 0, {}
            for cid, _, _, paths, _ in cleaners:
                if not paths:
                    per[cid] = "Papelera"
                    continue
                sz = sum(folder_size_bytes(p, pat) for p, pat in paths)
                grand += sz
                per[cid] = format_bytes(sz)

            def _ui():
                if win.winfo_exists():
                    for k, v in per.items():
                        size_lbls[k].config(text=v)
                    lbl_total.config(text=f"Recuperable: {format_bytes(grand)}", fg=TEXT)
                status_bar.finish(True, f"Limpieza · {format_bytes(grand)} recuperables")

            root.after(0, _ui)

        threading.Thread(target=worker, daemon=True).start()

    def run_clean():
        chosen = [(t, c) for v, t, c in vars_map.values() if v.get()]
        if not chosen:
            messagebox.showinfo(tr("Sin selección", "No selection"), tr("Marca al menos una categoría.", "Select at least one category."))
            return
        status_bar.start(tr(f"Limpiando {len(chosen)} categorías", f"Cleaning {len(chosen)} categories"))
        cmds = [_SAFE_RM_HELPER] + [line for t, c in chosen for line in (f"Write-Output 'Limpiando: {t}'", c)]

        def _after_clean(ok, _l):
            record_audit_event("cleaner_run", target=", ".join(t for t, _ in chosen), outcome="ok" if ok else "error")
            root.after(0, lambda: (status_bar.finish(ok, tr("Limpieza completada", "Cleanup completed") if ok else tr("Limpieza cancelada o con errores", "Cleanup cancelled or failed")), win.winfo_exists() and calc_sizes()))

        run_ps_elevated(
            "\n".join(cmds), visible=False, cwd=base_dir,
            on_done=_after_clean,
            on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)),
        )

    query_auto_schedule = _build_cleaner_schedule_box(q_tab, win, root, base_dir, status_bar, cleaners)
    bottom = tk.Frame(q_tab, bg=BG)
    bottom.pack(fill="x", padx=12, pady=(0, 12))
    make_btn(bottom, tr("Recalcular", "Recalculate"), calc_sizes, "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, tr("Limpiar seleccionados ahora", "Clean selected now"), run_clean, "primary", 14, 5, 9).pack(side="right")
    return calc_sizes, query_auto_schedule


def open_cleaner_panel(root, base_dir, status_bar):
    from software_cleaner_panel import build_deep_cleaner_views

    win = tk.Toplevel(root)
    win.title(tr("Limpieza del Sistema", "System Cleaner"))
    win.geometry("860x560")
    win.minsize(760, 500)
    win.configure(bg=BG)

    nav = tk.Frame(win, bg=SURFACE, padx=12)
    nav.pack(fill="x")
    c_btns, c_lines, c_frames = {}, {}, {}

    def switch_c(tid):
        for k, fr in c_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                c_btns[k].config(fg=TEXT)
                c_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                c_btns[k].config(fg=MUTED)
                c_lines[k].config(bg=SURFACE)

    for tid, lbl in [("quick", "Limpieza rápida y Auto"), ("large", "Archivos grandes"), ("dups", "Duplicados (SHA-256)"), ("winsxs", "Caché WinSxS")]:
        box = tk.Frame(nav, bg=SURFACE)
        box.pack(side="left", padx=(0, 4))
        b = tk.Button(box, text=lbl, command=lambda t=tid: switch_c(t), bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT, relief="flat", bd=0, highlightthickness=0, padx=12, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2")
        b.pack()
        ln = tk.Frame(box, bg=SURFACE, height=2)
        ln.pack(fill="x")
        c_btns[tid], c_lines[tid] = b, ln
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")

    c_body = tk.Frame(win, bg=BG)
    c_body.pack(fill="both", expand=True)
    for tid in ("quick", "large", "dups", "winsxs"):
        c_frames[tid] = tk.Frame(c_body, bg=BG)

    calc_sizes, query_auto_schedule = _build_quick_clean_tab(c_frames["quick"], win, root, base_dir, status_bar)
    build_deep_cleaner_views(c_frames["large"], c_frames["dups"], c_frames["winsxs"], root, base_dir, status_bar)
    switch_c("quick")
    calc_sizes()
    query_auto_schedule()
