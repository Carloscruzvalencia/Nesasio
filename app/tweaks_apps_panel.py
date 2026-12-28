import os
import subprocess
import threading
import time
import tkinter as tk
from tkinter import messagebox

from catalogs import (
    APPX_CATALOG,
    TWEAKS_CATALOG,
    check_tweak_applied,
    is_appx_installed,
)
from i18n import tr
from panels import (
    ACCENT,
    BG,
    BORDER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    REBOOT_TWEAKS,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
    make_scrollable,
)
from safety_guard import (
    build_backup_ps_snippet,
    confirm_typed_action,
    create_system_backup,
    record_audit_event,
)
from win_api import is_admin, query_installed_appx, run_ps_elevated

_TWEAK_BACKUP_KEYS = {
    "core_isolation": ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"],
    "fast_startup": ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power"],
    "hags": ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers"],
    "detailed_bsod": ["HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl"],
    "block_searchhost": ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search"],
    "remove_edge": ["HKLM\\SOFTWARE\\Policies\\Microsoft\\EdgeUpdate"],
    "remove_onedrive": ["HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive"],
}

_REAPPLY_TASK = "NesasioPostUpdateReapply"
_CAUTION_IDS = {"remove_edge", "core_isolation", "remove_onedrive", "block_searchhost"}
_UNWATCHED_IDS = {"remove_edge", "remove_onedrive", "ps7_default"}


def _populate_tweak_rows(inner, root, guardian, run_cmd):
    status_lbls, check_vars = {}, {}
    for idx, (tid, name, level, impact, cmd_apply, cmd_revert) in enumerate(TWEAKS_CATALOG):
        var = tk.BooleanVar(value=False)
        check_vars[tid] = (var, name, cmd_apply, cmd_revert)
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT
        is_caution = level == "Caution"

        b_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=8)
        b_wrap.grid(row=idx, column=0, sticky="nsew")
        tk.Label(b_wrap, text="CAUTION" if is_caution else "SAFE", bg="#292111" if is_caution else "#132620", fg=WARN if is_caution else OK, font=("Consolas", 8, "bold"), width=8, pady=2).pack(anchor="w")

        cb_wrap = tk.Frame(inner, bg=rbg, pady=4, padx=4)
        cb_wrap.grid(row=idx, column=1, sticky="nsew")
        tk.Checkbutton(cb_wrap, text=name, variable=var, bg=rbg, fg=TEXT, selectcolor=BG, activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9), anchor="w").pack(fill="x", anchor="w")

        st_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=6)
        st_wrap.grid(row=idx, column=2, sticky="nsew")
        lbl = tk.Label(st_wrap, text="...", bg=rbg, fg=DIM, font=("Consolas", 8), anchor="w")
        lbl.pack(anchor="w")
        status_lbls[tid] = lbl

        imp_wrap = tk.Frame(inner, bg=rbg, pady=5, padx=6)
        imp_wrap.grid(row=idx, column=3, sticky="nsew")
        tk.Label(imp_wrap, text=impact, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(fill="x", anchor="w")

        act_wrap = tk.Frame(inner, bg=rbg, pady=4, padx=8)
        act_wrap.grid(row=idx, column=4, sticky="nsew")

        def _apply(t_id=tid, t_name=name, c=cmd_apply):
            bkp_keys = _TWEAK_BACKUP_KEYS.get(t_id, [])
            bkp_note = ""
            if bkp_keys:
                bkp = create_system_backup(os.path.dirname(os.path.abspath(__file__)), f"tweak_{t_id}", reg_keys=bkp_keys)
                bkp_note = tr(f"Backup .reg previo en: {bkp['backup_dir']}", f"Pre-change .reg backup at: {bkp['backup_dir']}")
                bkp_ps = build_backup_ps_snippet(bkp["backup_dir"], reg_keys=bkp_keys)
                if bkp_ps:
                    c = bkp_ps + "\n" + c
            if t_id in _CAUTION_IDS and not confirm_typed_action(
                root,
                tr(f"Confirmar tweak avanzado — {t_name}", f"Confirm advanced tweak — {t_name}"),
                tr(f"Vas a aplicar un ajuste avanzado marcado como CAUTION:\n{t_name}", f"You are about to apply a CAUTION system tweak:\n{t_name}"),
                tr(
                    "Este cambio modifica o elimina componentes de Windows. Puede ser difícil de revertir "
                    "y requerir reinicio o un Punto de restauración.",
                    "This change modifies or removes Windows components. It may be difficult to revert "
                    "and may require a reboot or a System Restore Point.",
                ),
                backup_note=bkp_note,
            ):
                return
            run_cmd(t_name, c, visible=(t_id in _UNWATCHED_IDS), on_after=lambda: (guardian["on"] and guardian["watched"].add(t_id), record_audit_event("tweak_applied", target=t_id, detail=t_name, outcome="ok")), needs_reboot=(t_id in REBOOT_TWEAKS))

        def _revert(t_id=tid, t_name=name, c=cmd_revert):
            guardian["watched"].discard(t_id)
            run_cmd(tr(f"Revertir {t_name}", f"Revert {t_name}"), c, on_after=lambda: record_audit_event("tweak_reverted", target=t_id, detail=t_name, outcome="ok"), needs_reboot=(t_id in REBOOT_TWEAKS))

        make_btn(act_wrap, tr("Revertir", "Revert"), _revert, "neutral", 8, 2, 8).pack(side="right", padx=(4, 0))
        make_btn(act_wrap, tr("Aplicar", "Apply"), _apply, "neutral", 8, 2, 8).pack(side="right")
    return status_lbls, check_vars


def _is_post_update_active():
    try:
        cp = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", _REAPPLY_TASK],
            check=False, capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return cp.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _build_post_update_ps(reapply_script):
    applied_cmds = [
        f"# {name}\n{ca}"
        for tid, name, _, _, ca, _ in TWEAKS_CATALOG
        if tid not in _UNWATCHED_IDS and check_tweak_applied(tid)
    ]
    script_body = [
        "# Auditor Deter - Auto-Reapply de telemetria y tweaks al iniciar tras Windows Update",
        "$ErrorActionPreference = 'SilentlyContinue'",
        "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' /v AllowTelemetry /t REG_DWORD /d 0 /f | Out-Null",
        "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AdvertisingInfo' /v DisabledByGroupPolicy /t REG_DWORD /d 1 /f | Out-Null",
        "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f | Out-Null",
        *applied_cmds,
    ]
    with open(reapply_script, "w", encoding="utf-8") as fh:
        fh.write("\n".join(script_body) + "\n")
    sp_esc = reapply_script.replace("'", "''")
    return (
        f"$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{sp_esc}\"'\n"
        "$trigger = New-ScheduledTaskTrigger -AtStartup\n"
        "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable\n"
        "$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n"
        f"Register-ScheduledTask -TaskName '{_REAPPLY_TASK}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null\n"
        f"Write-Output '[OK] Auto-Reapply post-Windows Update activado ({len(applied_cmds)} tweaks protegidos)'"
    )


def _build_tweaks_footer(parent, check_vars, toggle_guardian, toggle_post_update, refresh_all, run_selected):
    bottom = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bottom.pack(fill="x", padx=12, pady=(0, 8))
    btn_guard = make_btn(bottom, "Guardián Tweaks: OFF", toggle_guardian, "neutral", 10, 5, 9)
    btn_guard.pack(side="left", padx=(0, 6))
    btn_reapply = make_btn(bottom, "Post-Update: OFF", toggle_post_update, "neutral", 10, 5, 9)
    btn_reapply.pack(side="left", padx=(0, 6))
    make_btn(bottom, "Actualizar", refresh_all, "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Marcar seguros", lambda: [v.set(tid not in (_CAUTION_IDS | _UNWATCHED_IDS)) for tid, (v, _, _, _) in check_vars.items()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Limpiar", lambda: [v.set(False) for v, _, _, _ in check_vars.values()], "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, "Aplicar seleccionados", lambda: run_selected(False), "primary", 12, 5, 9).pack(side="right", padx=(6, 0))
    make_btn(bottom, "Revertir seleccionados", lambda: run_selected(True), "neutral", 12, 5, 9).pack(side="right")
    return btn_guard, btn_reapply


def _check_reverted_tweaks(guardian, tweak_map, append_log, run_cmd):
    if not (guardian["on"] and guardian["watched"]):
        return
    now = time.monotonic()
    reverted = [tid for tid in list(guardian["watched"]) if not check_tweak_applied(tid) and now - guardian["cooldown"].get(tid, 0.0) >= 30.0]
    if not reverted:
        return
    for tid in reverted:
        guardian["cooldown"][tid] = now
    cmds = [f"Write-Output '[GUARDIAN TWEAK] Reaplicando: {tweak_map[tid][0]}'; {tweak_map[tid][1]}" for tid in reverted]
    guardian["reapplied"] += len(reverted)
    append_log("Guardián Tweaks (auto-reaplicado)", "Detectados revertidos: " + ", ".join(tweak_map[t][0] for t in reverted))
    run_cmd(f"Guardián reaplicando {len(reverted)} tweak(s)", "\n".join(cmds))


def build_tweaks_tab(parent, root, base_dir, status_bar, append_log):
    """Pestaña de Tweaks con columnas grid alineadas, badges SAFE/CAUTION y Guardián Tweaks."""
    inner = make_scrollable(parent)
    for col_i, min_s in [(0, 78), (1, 310), (2, 95)]:
        inner.columnconfigure(col_i, minsize=min_s)
    inner.columnconfigure(3, weight=1)

    tweak_map = {tid: (name, cmd_apply) for tid, name, _, _, cmd_apply, _ in TWEAKS_CATALOG}
    guardian = {"on": False, "watched": set(), "reapplied": 0, "cooldown": {}}
    reapply_script = os.path.join(base_dir, "reapply_telemetry.ps1")
    reapply_on = [False]

    def refresh_all():
        for tid, lbl in status_lbls.items():
            ok = check_tweak_applied(tid)
            lbl.config(text="Aplicado" if ok else "No aplicado", fg=OK if ok else DIM)

    def run_cmd(title, body, visible=False, on_after=None, needs_reboot=False):
        status_bar.start(title)
        run_ps_elevated(
            body, visible=visible, cwd=base_dir,
            on_done=lambda ok, _l: root.after(0, lambda: (parent.winfo_exists() and (refresh_all(), on_after and on_after()), status_bar.finish(ok, f"{title} completado{' · Reinicia Windows para aplicar' if (ok and needs_reboot) else ''}" if ok else f"{title} cancelado o con errores"))),
            on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)),
        )

    status_lbls, check_vars = _populate_tweak_rows(inner, root, guardian, run_cmd)

    def toggle_tweak_guardian():
        guardian["on"] = not guardian["on"]
        if guardian["on"]:
            guardian["watched"] = {tid for tid, *_ in TWEAKS_CATALOG if tid not in _UNWATCHED_IDS and check_tweak_applied(tid)}
            btn_guard.config(text=f"Guardián Tweaks: ON ({len(guardian['watched'])})", bg="#132620", fg=OK)
            append_log("Guardián Tweaks", f"Activado vigilando {len(guardian['watched'])} tweaks aplicados.")
            status_bar.finish(True, f"Guardián Tweaks activo · Vigilando {len(guardian['watched'])} tweaks{'' if is_admin() else ' (aviso: pedirá UAC si no eres Admin)'}")
        else:
            btn_guard.config(text="Guardián Tweaks: OFF", bg=ELEVATED, fg=TEXT)
            append_log("Guardián Tweaks", "Desactivado.")
            status_bar.set_idle("Guardián Tweaks desactivado")

    def guardian_tick():
        if parent.winfo_exists():
            _check_reverted_tweaks(guardian, tweak_map, append_log, run_cmd)
            parent.after(5000, guardian_tick)

    def run_selected(revert=False):
        chosen = [(tid, n, cr if revert else ca) for tid, (v, n, ca, cr) in check_vars.items() if v.get()]
        if not chosen:
            messagebox.showinfo("Sin selección", "Marca al menos un tweak.")
            return
        if not revert and any(tid in _CAUTION_IDS for tid, _, _ in chosen):
            caution_names = ", ".join(n for tid, n, _ in chosen if tid in _CAUTION_IDS)
            if not confirm_typed_action(
                root,
                tr(f"Aplicar {len(chosen)} tweaks (incluye CAUTION)", f"Apply {len(chosen)} tweaks (includes CAUTION)"),
                tr(f"La selección incluye ajustes críticos: {caution_names}", f"Selection includes critical tweaks: {caution_names}"),
                tr(
                    "Los tweaks marcados como CAUTION modifican o eliminan componentes esenciales del sistema. "
                    "Asegúrate de tener una copia de seguridad y un Punto de restauración antes de continuar.",
                    "CAUTION tweaks modify or remove core OS components. "
                    "Make sure you have a full backup and a System Restore Point before continuing.",
                ),
            ):
                return
        for tid, _, _ in chosen:
            guardian["watched"].discard(tid) if revert else (guardian["on"] and tid not in _UNWATCHED_IDS and guardian["watched"].add(tid))
        verb = "Revirtiendo" if revert else "Aplicando"
        run_cmd(f"{verb} {len(chosen)} tweak(s)", "\n".join(line for _, n, c in chosen for line in (f"Write-Output '{verb}: {n}'", c)), needs_reboot=any(tid in REBOOT_TWEAKS for tid, _, _ in chosen))

    def query_post_update():
        threading.Thread(target=lambda: (active := _is_post_update_active(), root.after(0, lambda: parent.winfo_exists() and (reapply_on.__setitem__(0, active), btn_reapply.config(text="Post-Update: ON" if active else "Post-Update: OFF", bg="#132620" if active else ELEVATED, fg=OK if active else TEXT)))), daemon=True).start()

    def toggle_post_update():
        if reapply_on[0]:
            run_cmd("Desactivando Post-Update Auto-Reapply", f"Unregister-ScheduledTask -TaskName '{_REAPPLY_TASK}' -Confirm:$false -ErrorAction SilentlyContinue; Write-Output '[OK] Auto-Reapply post-Update desactivado'", on_after=query_post_update)
            return
        try:
            ps = _build_post_update_ps(reapply_script)
        except OSError as exc:
            messagebox.showerror("Error", f"No se pudo escribir {reapply_script}:\n{exc}")
            return
        run_cmd("Activando Post-Update Auto-Reapply", ps, on_after=query_post_update)

    btn_guard, btn_reapply = _build_tweaks_footer(parent, check_vars, toggle_tweak_guardian, toggle_post_update, refresh_all, run_selected)
    refresh_all()
    query_post_update()
    parent.after(5000, guardian_tick)


def _build_appx_uninstall_cmds(chosen):
    cmds = []
    for name, pats, _, _, is_od in chosen:
        cmds.append(f"Write-Output 'Desinstalando: {name.replace(chr(39), chr(39)*2)}'")
        if is_od:
            cmds.append(
                "taskkill.exe /F /IM OneDrive.exe 2>$null | Out-Null; "
                "$od64 = \"$env:SystemRoot\\SysWOW64\\OneDriveSetup.exe\"; $od32 = \"$env:SystemRoot\\System32\\OneDriveSetup.exe\"; "
                "if (Test-Path $od64) { Start-Process $od64 '/uninstall' -Wait } elseif (Test-Path $od32) { Start-Process $od32 '/uninstall' -Wait }; "
                "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'OneDrive' -Force -ErrorAction SilentlyContinue; "
                "reg.exe add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive' /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f | Out-Null"
            )
        for p in pats:
            pe = p.replace("'", "''")
            cmds.append(
                f"Get-AppxPackage -AllUsers '{pe}' | Remove-AppxPackage -AllUsers -ErrorAction Continue; "
                f"Get-AppxProvisionedPackage -Online | Where-Object {{ $_.PackageName -like '{pe}' }} | Remove-AppxProvisionedPackage -Online -ErrorAction Continue | Out-Null"
            )
    return cmds


def _populate_appx_rows(inner):
    state_map, rows = {}, []
    for idx, entry in enumerate(APPX_CATALOG):
        name, patterns, _safe, impact, _od = entry
        var = tk.BooleanVar(value=False)
        state_map[name] = {"var": var, "entry": entry, "installed": False}
        rbg = BG if idx % 2 == 0 else ZEBRA_ALT
        row = tk.Frame(inner, bg=rbg, padx=8, pady=4)
        tk.Checkbutton(row, text=name, variable=var, bg=rbg, fg=TEXT, selectcolor=BG, activebackground=rbg, activeforeground=TEXT, font=("Segoe UI", 9), width=26, anchor="w").pack(side="left")
        lbl_st = tk.Label(row, text="...", bg=rbg, fg=DIM, font=("Consolas", 8), width=13, anchor="w")
        lbl_st.pack(side="left", padx=(4, 8))
        tk.Label(row, text=", ".join(patterns), bg=rbg, fg=DIM, font=("Consolas", 8), width=32, anchor="w").pack(side="left", padx=(0, 8))
        tk.Label(row, text=impact, bg=rbg, fg=MUTED, font=("Segoe UI", 9), anchor="w").pack(side="left", fill="x", expand=True)
        rows.append((row, name, patterns, impact, lbl_st))
    return state_map, rows


def _build_appx_subtab(appx_tab, parent, root, base_dir, status_bar):
    top = tk.Frame(appx_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    top.pack(fill="x", padx=12, pady=(10, 8))
    tk.Label(top, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
    search_var = tk.StringVar()
    tk.Entry(top, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=26, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=4, padx=(0, 10))
    only_inst_var = tk.BooleanVar(value=False)
    tk.Checkbutton(top, text="Solo instaladas", variable=only_inst_var, bg=SURFACE, fg=TEXT, selectcolor=BG, activebackground=SURFACE, activeforeground=TEXT, font=("Segoe UI", 9)).pack(side="left")
    lbl_info = tk.Label(top, text="Sin escanear", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=10, pady=3)
    lbl_info.pack(side="right")

    state_map, rows = _populate_appx_rows(make_scrollable(appx_tab))

    def apply_filter(*_):
        q, only = search_var.get().strip().lower(), only_inst_var.get()
        for row, name, pats, imp, _ in rows:
            show = (not only or state_map[name]["installed"]) and (not q or q in (name + " " + " ".join(pats) + " " + imp).lower())
            row.pack(fill="x") if show else row.pack_forget()

    search_var.trace_add("write", apply_filter)
    only_inst_var.trace_add("write", apply_filter)
    apply_filter()

    def scan_installed():
        lbl_info.config(text="Escaneando...", fg=WARN)
        status_bar.start("Escaneando paquetes Appx instalados")

        def worker():
            installed = query_installed_appx()
            cnt = 0
            for meta in state_map.values():
                _, pats, _, _, is_od = meta["entry"]
                meta["installed"] = is_appx_installed(pats, is_od, installed)
                cnt += int(meta["installed"])

            def render():
                if parent.winfo_exists():
                    for _, name, _, _, lbl_st in rows:
                        inst = state_map[name]["installed"]
                        lbl_st.config(text="Instalada" if inst else "No instalada", fg=WARN if inst else DIM)
                    lbl_info.config(text=f"{cnt} / {len(APPX_CATALOG)} instaladas", fg=OK)
                    apply_filter()
                status_bar.finish(True, f"Apps · {cnt} de {len(APPX_CATALOG)} instaladas")

            root.after(0, render)

        threading.Thread(target=worker, daemon=True).start()

    def uninstall_selected():
        chosen = [m["entry"] for m in state_map.values() if m["var"].get()]
        if not chosen:
            messagebox.showinfo("Sin selección", "Marca al menos una aplicación.")
            return
        preview = ", ".join(e[0] for e in chosen[:10]) + ("..." if len(chosen) > 10 else "")
        if len(chosen) >= 3 or any("onedrive" in e[0].lower() or "edge" in e[0].lower() for e in chosen):
            if not confirm_typed_action(
                root,
                tr(f"Desinstalar {len(chosen)} aplicación(es)", f"Uninstall {len(chosen)} app(s)"),
                tr(f"Se desinstalarán {len(chosen)} aplicaciones seleccionadas:\n{preview}", f"{len(chosen)} selected app(s) will be uninstalled:\n{preview}"),
                tr(
                    "La desinstalación de paquetes del sistema puede eliminar datos locales de esas apps "
                    "y afectar funciones integradas de Windows.",
                    "Uninstalling system packages may remove local app data and affect integrated Windows features.",
                ),
            ):
                return
        elif not messagebox.askyesno(tr("Confirmar", "Confirm"), tr(f"¿Desinstalar {len(chosen)} apps seleccionadas?\n{preview}", f"Uninstall {len(chosen)} selected app(s)?\n{preview}")):
            return
        status_bar.start(f"Desinstalando {len(chosen)} app(s)")
        run_ps_elevated("\n".join(_build_appx_uninstall_cmds(chosen)), visible=False, cwd=base_dir, on_done=lambda ok, _l: (record_audit_event("appx_uninstalled", target=", ".join(e[0] for e in chosen[:10]), detail=f"count={len(chosen)}", outcome="ok" if ok else "error"), root.after(0, lambda: (status_bar.finish(ok, tr("Desinstalación completada", "Uninstall complete") if ok else tr("Cancelado o con errores", "Cancelled or failed")), parent.winfo_exists() and scan_installed()))), on_progress=lambda ln: root.after(0, lambda: status_bar.update_detail(ln)))

    bottom = tk.Frame(appx_tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bottom.pack(fill="x", padx=12, pady=(0, 8))
    make_btn(bottom, "Seleccionar bloatware instalado", lambda: [m["var"].set(bool(m["installed"] and m["entry"][2])) for m in state_map.values()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Limpiar selección", lambda: [m["var"].set(False) for m in state_map.values()], "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(bottom, "Actualizar", scan_installed, "neutral", 10, 5, 9).pack(side="left")
    make_btn(bottom, "Desinstalar seleccionadas", uninstall_selected, "danger", 14, 5, 9).pack(side="right")
    return scan_installed


def build_apps_tab(parent, root, base_dir, status_bar):
    """Pestaña Apps: Bloatware (Appx/OneDrive), Programas Win32 + Restos y Actualizador Winget."""
    from software_cleaner_panel import build_win32_uninstaller_view, build_winget_updater_view

    sub_nav = tk.Frame(parent, bg=SURFACE, padx=12)
    sub_nav.pack(fill="x")
    a_btns, a_lines, a_frames = {}, {}, {}
    a_loaded = {"appx": False, "win32": False, "winget": False}
    scanners = {}

    def switch_a(tid):
        for k, fr in a_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                a_btns[k].config(fg=TEXT)
                a_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                a_btns[k].config(fg=MUTED)
                a_lines[k].config(bg=SURFACE)
        if not a_loaded[tid]:
            a_loaded[tid] = True
            scanners[tid]()

    for tid, lbl in [("appx", "Bloatware (Appx / OneDrive)"), ("win32", "Programas Win32 + Restos"), ("winget", "Actualizador (Winget)")]:
        box = tk.Frame(sub_nav, bg=SURFACE)
        box.pack(side="left", padx=(0, 4))
        b = tk.Button(box, text=lbl, command=lambda t=tid: switch_a(t), bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT, relief="flat", bd=0, highlightthickness=0, padx=12, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2")
        b.pack()
        ln = tk.Frame(box, bg=SURFACE, height=2)
        ln.pack(fill="x")
        a_btns[tid], a_lines[tid] = b, ln
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x")

    a_body = tk.Frame(parent, bg=BG)
    a_body.pack(fill="both", expand=True)
    for tid in ("appx", "win32", "winget"):
        a_frames[tid] = tk.Frame(a_body, bg=BG)

    scanners["appx"] = _build_appx_subtab(a_frames["appx"], parent, root, base_dir, status_bar)
    scanners["win32"] = build_win32_uninstaller_view(a_frames["win32"], root, base_dir, status_bar)
    scanners["winget"] = build_winget_updater_view(a_frames["winget"], root, base_dir, status_bar)
    return lambda: switch_a("appx")
