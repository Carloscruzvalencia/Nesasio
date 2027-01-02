"""Pestaña dedicada de Tareas Programadas con información forense completa e Inspector XML."""

import datetime
import logging
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from i18n import tr
from panels import (
    ACCENT,
    BG,
    BORDER,
    DANGER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
)
from safety_guard import confirm_typed_action, prepare_backup_dir, record_audit_event
from tasks_engine import query_all_tasks_detailed, verify_task_disabled_status
from win_api import get_all_processes, run_ps_elevated

_LOG = logging.getLogger("nesasio")


def _ps_quote(val):
    return "'" + str(val or "").replace("'", "''") + "'"


def _query_task_xml(full_path):
    """Obtiene el XML raw de una tarea programada vía schtasks.exe /Query /XML."""
    try:
        cp = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", full_path, "/XML"],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return (cp.stdout or "").strip() if cp.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _save_task_xml_backup(base_dir, task):
    """Guarda el XML actual de la tarea en app/backups/ antes de eliminarla."""
    xml = _query_task_xml(task["full_path"])
    if not xml:
        return ""
    bkp_dir = prepare_backup_dir(base_dir, f"task_{task['name']}")
    safe_fn = "".join(c if (c.isalnum() or c in "_-") else "_" for c in task["name"])[:60] or "task"
    out_path = os.path.join(bkp_dir, f"{safe_fn}.xml")
    try:
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(xml)
        record_audit_event(
            "backup_created",
            target=task["full_path"],
            detail=f"xml_backup={out_path}",
            outcome="ok",
            backup_dir=bkp_dir,
            base_dir=base_dir,
        )
        return bkp_dir
    except OSError as exc:
        _LOG.debug("Task XML backup failed: %s", exc)
        return ""


def _open_task_inspector(root, task):
    """Ventana modal/detalle con todos los metadatos de la tarea y su XML completo."""
    win = tk.Toplevel(root)
    win.title(tr(f"Inspector de tarea — {task['name']}", f"Task Inspector — {task['name']}"))
    win.configure(bg=BG)
    win.geometry("760x580")
    win.minsize(600, 440)

    hdr = tk.Frame(win, bg=SURFACE, padx=14, pady=10)
    hdr.pack(fill="x")
    tk.Label(hdr, text=task["name"], bg=SURFACE, fg=TEXT, font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
    tk.Label(hdr, text=task["full_path"], bg=SURFACE, fg=MUTED, font=("Consolas", 9), anchor="w").pack(fill="x")
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")

    info_box = tk.Frame(win, bg=BG, padx=14, pady=10)
    info_box.pack(fill="x")
    fields = [
        (tr("Estado", "State"), task["state"]),
        (tr("Autor / Cuenta", "Author / Account"), f"{task['who']}  {'[HIGHEST]' if task.get('run_level') == 'Highest' else ''}".strip()),
        (tr("Añadida (XML)", "Created (XML)"), task["created"]),
        (tr("Desencadenadores", "Triggers"), task["triggers_text"]),
        (tr("Qué hace (Acción)", "Action"), task["action_text"]),
        (tr("Ejecutable resuelto", "Resolved path"), task["exe_resolved"] or "-"),
        (tr("Firma digital", "Signature"), task["signature"]),
        (tr("Próxima ejecución", "Next run"), task["next_run"]),
        (tr("Última ejecución", "Last run"), f"{task['last_run']}  ·  {task['last_result']}"),
        (tr("Descripción", "Description"), task["description"] or "-"),
    ]
    if task.get("anomaly"):
        fields.insert(0, (tr("⚠ Anomalía", "⚠ Anomaly"), task["anomaly"]))
    for row_i, (lbl, val) in enumerate(fields):
        tk.Label(info_box, text=lbl + ":", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold"), width=18, anchor="nw").grid(row=row_i, column=0, sticky="nw", pady=2)
        fg_val = "#F87171" if (lbl.startswith("⚠") or "Sin firma" in val or "ausente" in val.lower()) else (OK if val == "Firmada (OK)" else TEXT)
        tk.Label(info_box, text=val, bg=BG, fg=fg_val, font=("Segoe UI", 9), justify="left", anchor="w", wraplength=540).grid(row=row_i, column=1, sticky="w", pady=2)

    lbl_xml = tk.Label(win, text=tr("Definición XML (cargando...)", "XML Definition (loading...)"), bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold"), anchor="w", padx=14)
    lbl_xml.pack(fill="x", pady=(4, 2))
    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=14, pady=(0, 8))
    txt = tk.Text(wrap, bg=SURFACE, fg=TEXT, font=("Consolas", 8), relief="flat", wrap="none", padx=8, pady=8)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview, style="Dark.Vertical.TScrollbar")
    txt.configure(yscrollcommand=vsb.set)
    txt.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    def _copy_xml():
        win.clipboard_clear()
        win.clipboard_append(txt.get("1.0", "end").strip())

    ftr = tk.Frame(win, bg=SURFACE, padx=14, pady=8)
    ftr.pack(fill="x")
    make_btn(ftr, tr("Copiar XML", "Copy XML"), _copy_xml, "neutral", 10, 3, 9).pack(side="left")
    if task["exe_resolved"] and os.path.isfile(task["exe_resolved"]):
        make_btn(
            ftr,
            tr("Abrir ubicación", "Open location"),
            lambda: subprocess.Popen(["explorer.exe", f"/select,{task['exe_resolved']}"]),
            "neutral", 10, 3, 9,
        ).pack(side="left", padx=(6, 0))
    make_btn(ftr, tr("Cerrar", "Close"), win.destroy, "primary", 12, 3, 9).pack(side="right")

    def _bg():
        xml = _query_task_xml(task["full_path"])

        def _ui():
            if not win.winfo_exists():
                return
            lbl_xml.config(text=tr("Definición XML completa", "Full XML Definition"))
            txt.insert("1.0", xml or tr("(XML no disponible o tarea oculta/restringida)", "(XML unavailable or hidden/restricted task)"))
            txt.config(state="disabled")

        root.after(0, _ui)

    threading.Thread(target=_bg, daemon=True).start()


def build_tasks_tab(parent, root, base_dir, status_bar, append_log, hooks=None):
    """Construye la pestaña dedicada 'Tareas' estilo Programador de Tareas forense."""
    hooks = hooks or {}
    get_persistent = hooks.get("get_persistent", lambda: {})
    get_disabled_forever = hooks.get("get_disabled_forever", lambda: set())
    on_toggle_persistent = hooks.get("on_toggle_persistent")
    on_toggle_disabled_forever = hooks.get("on_toggle_disabled_forever")
    on_notify = hooks.get("on_notify")
    state = {
        "tasks": [],
        "row_map": {},
        "sort_col": None,
        "sort_desc": False,
        "loading": False,
    }

    # Toolbar
    tb = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=7)
    tb.pack(fill="x", padx=12, pady=(8, 8))

    search_var = tk.StringVar()
    ent_q = tk.Entry(tb, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=18, font=("Segoe UI", 9), highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1)
    ent_q.pack(side="left", ipady=4, padx=(0, 6))
    tk.Label(tb, text=tr("Carpeta:", "Folder:"), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(2, 4))
    folder_var = tk.StringVar(value=tr("Todas", "All"))
    cb_folder = ttk.Combobox(tb, textvariable=folder_var, state="readonly", width=15, style="Dark.TCombobox", values=[tr("Todas", "All")])
    cb_folder.pack(side="left", ipady=2, padx=(0, 8))

    filter_choices = [
        tr("Todas", "All"),
        tr("Solo terceros (no Microsoft)", "Third-party only (non-Microsoft)"),
        tr("Ocultas / Anomalías", "Hidden / Anomalies"),
        tr("Sin firma / Ausentes", "Unsigned / Missing"),
        tr("En ejecución", "Running"),
        tr("Listas", "Ready"),
        tr("Deshabilitadas", "Disabled"),
        tr("Privilegio Highest", "Highest privilege"),
        tr("Blindadas [SYSTEM]", "Shielded [SYSTEM]"),
        tr("Persistentes de Windows", "Windows Persistent"),
        tr("Deshabilitar para siempre", "Disabled Forever"),
    ]
    filter_var = tk.StringVar(value=filter_choices[0])
    cb_flt = ttk.Combobox(tb, textvariable=filter_var, state="readonly", width=22, style="Dark.TCombobox", values=filter_choices)
    cb_flt.pack(side="left", ipady=2, padx=(0, 8))

    lbl_count = tk.Label(tb, text="0", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=8, pady=3)
    lbl_count.pack(side="left")

    # Treeview
    tframe = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    tframe.pack(fill="both", expand=True, padx=12)
    cols = ("name", "folder", "state", "who", "created", "triggers", "next", "last", "result", "sig", "action")
    tv = ttk.Treeview(tframe, columns=cols, show="headings", style="Dark.Treeview", selectmode="browse")
    col_defs = [
        ("name", tr("Nombre", "Name"), 185, "w"),
        ("folder", tr("Carpeta", "Folder"), 115, "w"),
        ("state", tr("Estado", "State"), 100, "center"),
        ("who", tr("Autor / Cuenta", "Author / Account"), 160, "w"),
        ("created", tr("Añadida", "Created"), 122, "center"),
        ("triggers", tr("Desencadenadores", "Triggers"), 190, "w"),
        ("next", tr("Próxima ejec.", "Next run"), 118, "center"),
        ("last", tr("Última ejec.", "Last run"), 118, "center"),
        ("result", tr("Resultado", "Result"), 145, "w"),
        ("sig", tr("Firma", "Signature"), 105, "center"),
        ("action", tr("Qué hace (Acción)", "Action"), 260, "w"),
    ]
    for cid, h, w, anc in col_defs:
        tv.heading(cid, text=h, command=lambda c=cid: _sort_by(c))
        tv.column(cid, width=w, anchor=anc, minwidth=60)
    vsb = ttk.Scrollbar(tframe, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    hsb = ttk.Scrollbar(tframe, orient="horizontal", command=tv.xview)
    tv.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    hsb.pack(side="bottom", fill="x")
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    for tag, bg, fg in [
        ("anomaly", "#3B1016", "#FCA5A5"),
        ("shielded", "#221215", "#F87171"),
        ("persistent", "#2B1A2E", "#E9D5FF"),
        ("disabled_forever", "#1D2330", "#93C5FD"),
        ("running", "#132620", OK),
        ("unsigned", "#292111", WARN),
        ("disabled", BG, DIM),
        ("ok_e", BG, MUTED),
        ("ok_o", ZEBRA_ALT, MUTED),
    ]:
        tv.tag_configure(tag, background=bg, foreground=fg)

    def _matches(t):
        q = search_var.get().strip().lower()
        if q:
            blob = f"{t['name']} {t['full_path']} {t['who']} {t['triggers_text']} {t['action_text']} {t['signature']} {t['description']}".lower()
            if q not in blob:
                return False
        fld = folder_var.get()
        if fld != tr("Todas", "All") and t["folder"] != fld:
            return False
        flt = filter_var.get()
        if flt == filter_choices[1]:  # non-Microsoft
            return t["folder"].lower() != "\\microsoft"
        if flt == filter_choices[2]:  # anomalies
            return bool(t.get("anomaly")) or "⚠" in t["state"]
        if flt == filter_choices[3]:  # unsigned / missing
            return t["signature"] not in ("Firmada (OK)", "N/A", "N/A (COM)")
        if flt == filter_choices[4]:  # running
            return t["state"] == "En ejecución"
        if flt == filter_choices[5]:  # ready
            return t["state"] == "Lista"
        if flt == filter_choices[6]:  # disabled
            return t["state"] == "Deshabilitada"
        if flt == filter_choices[7]:  # highest
            return t.get("run_level") == "Highest"
        if flt == filter_choices[8]:  # shielded
            return bool(t.get("shielded"))
        if flt == filter_choices[9]:  # persistent
            return f"task:{t['full_path']}" in get_persistent()
        if flt == filter_choices[10]:  # disabled forever
            return f"task:{t['full_path']}" in get_disabled_forever()
        return True

    def _tag_for(t, idx):
        tk_key = f"task:{t['full_path']}"
        if t.get("anomaly") or "⚠" in t["state"]:
            return "anomaly"
        if t.get("shielded"):
            return "shielded"
        if tk_key in get_persistent():
            return "persistent"
        if tk_key in get_disabled_forever() and t["state"] != "En ejecución":
            return "disabled_forever"
        if t["state"] == "En ejecución":
            return "running"
        if t["signature"] not in ("Firmada (OK)", "N/A", "N/A (COM)"):
            return "unsigned"
        if t["state"] == "Deshabilitada":
            return "disabled"
        return "ok_e" if idx % 2 == 0 else "ok_o"

    def _render():
        prev = tv.selection()
        visible = [t for t in state["tasks"] if _matches(t)]
        sc = state["sort_col"]
        if sc:
            kmap = {
                "name": lambda x: x["name"].lower(),
                "folder": lambda x: x["folder"].lower(),
                "state": lambda x: x["state"].lower(),
                "who": lambda x: x["who"].lower(),
                "created": lambda x: x["created"],
                "triggers": lambda x: x["triggers_text"].lower(),
                "next": lambda x: x["next_run"],
                "last": lambda x: x["last_run"],
                "result": lambda x: x["last_result"].lower(),
                "sig": lambda x: x["signature"].lower(),
                "action": lambda x: x["action_text"].lower(),
            }
            visible.sort(key=kmap[sc], reverse=state["sort_desc"])
        tv.delete(*tv.get_children())
        state["row_map"].clear()
        for idx, t in enumerate(visible):
            iid = t["full_path"]
            tk_key = f"task:{iid}"
            state["row_map"][iid] = t
            prefix = ""
            if t.get("shielded"):
                prefix += "🛡 "
            if tk_key in get_persistent():
                prefix += "📌 "
            if tk_key in get_disabled_forever():
                prefix += "🔒 "
            tv.insert(
                "", "end", iid=iid,
                values=(
                    prefix + t["name"],
                    t["folder"], t["state"], t["who"], t["created"],
                    t["triggers_text"], t["next_run"], t["last_run"],
                    t["last_result"], t["signature"], t["action_text"],
                ),
                tags=(_tag_for(t, idx),),
            )
        lbl_count.config(text=tr(f"{len(visible)} / {len(state['tasks'])} tareas", f"{len(visible)} / {len(state['tasks'])} tasks"))
        if prev and tv.exists(prev[0]):
            tv.selection_set(prev[0])

    def _sort_by(col):
        if state["sort_col"] == col:
            state["sort_desc"] = not state["sort_desc"]
        else:
            state["sort_col"] = col
            state["sort_desc"] = False
        _render()

    def _selected_task():
        sel = tv.selection()
        return state["row_map"].get(sel[0]) if sel else None

    def scan_tasks():
        if state["loading"]:
            return
        state["loading"] = True
        status_bar.start(tr("Escaneando tareas programadas (metadatos, firmas y TaskCache)…", "Scanning scheduled tasks (metadata, signatures & TaskCache)…"))

        def _worker():
            tasks = query_all_tasks_detailed(timeout=25, include_signatures=True, include_forensics=True)

            def _ui():
                state["loading"] = False
                if not parent.winfo_exists():
                    return
                state["tasks"] = tasks
                folders = [tr("Todas", "All")] + sorted({t["folder"] for t in tasks}, key=str.lower)
                cb_folder.config(values=folders)
                if folder_var.get() not in folders:
                    folder_var.set(folders[0])
                _render()
                anomalies = sum(1 for t in tasks if t.get("anomaly") or "⚠" in t["state"])
                unsigned = sum(1 for t in tasks if t["signature"] not in ("Firmada (OK)", "N/A", "N/A (COM)"))
                status_bar.finish(
                    True,
                    tr(
                        f"Tareas · {len(tasks)} cargadas ({anomalies} anomalías · {unsigned} sin firma/ausentes)",
                        f"Tasks · {len(tasks)} loaded ({anomalies} anomalies · {unsigned} unsigned/missing)",
                    ),
                )

            root.after(0, _ui)

        threading.Thread(target=_worker, daemon=True).start()

    def _inspect(_e=None):
        t = _selected_task()
        if t:
            _open_task_inspector(root, t)

    def _open_loc():
        t = _selected_task()
        if not t:
            return
        p = t.get("exe_resolved") or ""
        if p and os.path.isfile(p):
            subprocess.Popen(["explorer.exe", f"/select,{p}"])
        else:
            messagebox.showinfo(tr("Ubicación no disponible", "Location unavailable"), tr("No se encontró el archivo ejecutable en disco.", "Executable file was not found on disk."))

    def _task_action(verb):
        t = _selected_task()
        if not t:
            return
        if t.get("shielded") and verb in ("disable", "delete"):
            bkp_dir = _save_task_xml_backup(base_dir, t)
            if not confirm_typed_action(
                root,
                tr(f"AVISO CRÍTICO [SYSTEM] — {t['name']}", f"CRITICAL WARNING [SYSTEM] — {t['name']}"),
                tr(f"'{t['full_path']}' está marcada como tarea vital de Windows.", f"'{t['full_path']}' is marked as a critical Windows task."),
                tr(
                    "Esta tarea es vital para la seguridad, recuperación o estabilidad del sistema. "
                    "Si la bloqueas o eliminas puede fallar o romper Windows, perder acceso o inhabilitar el dispositivo.",
                    "This task is vital for Windows security, recovery, or stability. "
                    "Disabling or deleting it may break Windows, cause loss of access, or disable your device.",
                ),
                backup_note=(tr(f"Backup XML guardado en: {bkp_dir}", f"XML backup saved at: {bkp_dir}") if bkp_dir else ""),
            ):
                record_audit_event("shield_cancelled", target=t["full_path"], detail=f"task_{verb}", outcome="cancelled")
                return
            record_audit_event("critical_override_accepted", target=t["full_path"], detail=f"task_{verb}", outcome="override")
        if t.get("anomaly") and "XML huérfano" in t["anomaly"]:
            messagebox.showinfo(tr("Solo lectura", "Read-only"), tr("Usa el Inspector o RECOVERY.md para revisar tareas anómalas.", "Use the Inspector or RECOVERY.md to review anomalous tasks."))
            return

        tp, tn = _ps_quote(t["task_path"]), _ps_quote(t["name"])
        if verb == "run":
            ps = (
                f"try {{ Start-ScheduledTask -TaskPath {tp} -TaskName {tn} -ErrorAction Stop; Write-Output '[OK] Tarea iniciada' }} "
                f"catch {{ Write-Output \"[ERROR] {t['name']}: $($_.Exception.Message)\" }}"
            )
            label = tr(f"Ejecutar {t['name']}", f"Run {t['name']}")
        elif verb == "enable":
            ps = (
                f"try {{ Enable-ScheduledTask -TaskPath {tp} -TaskName {tn} -ErrorAction Stop | Out-Null; Write-Output '[OK] Tarea habilitada' }} "
                f"catch {{ Write-Output \"[ERROR] {t['name']}: $($_.Exception.Message)\" }}"
            )
            label = tr(f"Habilitar {t['name']}", f"Enable {t['name']}")
        elif verb == "disable":
            ps = (
                f"try {{ Disable-ScheduledTask -TaskPath {tp} -TaskName {tn} -ErrorAction Stop | Out-Null; "
                f"$__st = (Get-ScheduledTask -TaskPath {tp} -TaskName {tn} -ErrorAction Stop).State; "
                f"$__xml = (& schtasks.exe /Query /TN {_ps_quote(t['full_path'])} /XML 2>$null | Out-String); "
                "if ($__st -ne 'Disabled') { "
                f"Write-Output \"[ERROR] {t['name']}: Windows mantuvo el estado '$__st' (no permitió deshabilitarla)\" "
                "} elseif ($__xml -match '<Enabled>\\s*true\\s*</Enabled>') { "
                f"Write-Output \"[ERROR] {t['name']}: API dice Disabled pero XML sigue con <Enabled>true</Enabled>\" "
                "} else { Write-Output '[OK] Tarea deshabilitada y verificada (API + XML)' } "
                f"}} catch {{ Write-Output \"[ERROR] {t['name']}: $($_.Exception.Message)\" }}"
            )
            label = tr(f"Deshabilitar {t['name']}", f"Disable {t['name']}")
        else:
            bkp_dir = _save_task_xml_backup(base_dir, t)
            if not confirm_typed_action(
                root,
                tr(f"Eliminar tarea — {t['name']}", f"Delete task — {t['name']}"),
                tr(f"Se eliminará permanentemente la tarea:\n{t['full_path']}", f"The task will be permanently deleted:\n{t['full_path']}"),
                tr(
                    "Eliminar una tarea programada puede interrumpir actualizaciones, copias de seguridad o funciones del software asociado.",
                    "Deleting a scheduled task may break updates, backups, or features of its associated software.",
                ),
                backup_note=(tr(f"Backup XML guardado en: {bkp_dir}", f"XML backup saved at: {bkp_dir}") if bkp_dir else ""),
            ):
                return
            ps = (
                f"try {{ Unregister-ScheduledTask -TaskPath {tp} -TaskName {tn} -Confirm:$false -ErrorAction Stop; Write-Output '[OK] Tarea eliminada' }} "
                f"catch {{ Write-Output \"[ERROR] {t['name']}: $($_.Exception.Message)\" }}"
            )
            label = tr(f"Eliminar {t['name']}", f"Delete {t['name']}")

        status_bar.start(label)

        def _done(ok, log_txt):
            err_lines = [ln.strip() for ln in (log_txt or "").splitlines() if "[ERROR]" in ln]
            real_ok = bool(ok) and not err_lines
            append_log(label, log_txt)
            record_audit_event("task_action", target=t["full_path"], detail=f"verb={verb} errs={len(err_lines)}", outcome="ok" if real_ok else "error")

            def _ui():
                if not real_ok:
                    reason = "\n".join(err_lines[:4]) if err_lines else (log_txt or tr("Permisos insuficientes o error desconocido.", "Insufficient permissions or unknown error.")).strip()[:400]
                    if on_notify:
                        on_notify("error", t["full_path"], reason[:220])
                    messagebox.showwarning(
                        tr(f"No se pudo completar — {t['name']}", f"Action failed — {t['name']}"),
                        tr(
                            f"No se pudo {verb} la tarea:\n{t['full_path']}\n\nMotivo:\n{reason}",
                            f"Could not {verb} task:\n{t['full_path']}\n\nReason:\n{reason}",
                        ),
                    )
                status_bar.finish(real_ok, label + (" · OK" if real_ok else " · Error / Sin permisos"))
                scan_tasks()

            root.after(0, _ui)

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_done)

    def _verify_selected():
        t = _selected_task()
        if not t:
            return
        status_bar.start(tr(f"Verificando {t['name']}…", f"Verifying {t['name']}…"))

        def _bg():
            xml = _query_task_xml(t["full_path"])
            running_exes = set(get_all_processes().keys())
            verdict, checks, is_ok = verify_task_disabled_status(t, xml_text=xml, running_exes=running_exes)

            def _ui():
                status_bar.finish(is_ok, f"{t['name']} · {verdict}")
                if not is_ok and on_notify and t.get("state") == "Deshabilitada":
                    on_notify("reenabled", t["full_path"], verdict)
                body = (
                    f"{t['full_path']}\n\n"
                    + tr("Resultado: ", "Verdict: ") + f"{verdict}\n\n"
                    + "\n".join(checks)
                )
                if is_ok:
                    messagebox.showinfo(tr("Verificación de tarea", "Task Verification"), body)
                else:
                    messagebox.showwarning(tr("Verificación de tarea", "Task Verification"), body)

            root.after(0, _ui)

        threading.Thread(target=_bg, daemon=True).start()

    make_btn(tb, tr("Actualizar", "Refresh"), scan_tasks, "primary", 10, 3, 9).pack(side="right")

    # Footer bar
    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    bar.pack(fill="x", padx=12, pady=(8, 8))
    make_btn(bar, tr("Inspeccionar / XML", "Inspect / XML"), _inspect, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, tr("Verificar", "Verify"), _verify_selected, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, tr("Abrir ubicación", "Open location"), _open_loc, "neutral", 10, 4, 9).pack(side="left", padx=(0, 6))
    make_btn(bar, tr("Eliminar", "Delete"), lambda: _task_action("delete"), "danger", 10, 4, 9).pack(side="right", padx=(6, 0))
    make_btn(bar, tr("Deshabilitar", "Disable"), lambda: _task_action("disable"), "primary", 10, 4, 9).pack(side="right", padx=(6, 0))
    make_btn(bar, tr("Habilitar", "Enable"), lambda: _task_action("enable"), "neutral", 10, 4, 9).pack(side="right", padx=(6, 0))
    make_btn(bar, tr("Ejecutar", "Run"), lambda: _task_action("run"), "neutral", 10, 4, 9).pack(side="right", padx=(6, 0))

    # Context menu & bindings
    def _on_rc(ev):
        rid = tv.identify_row(ev.y)
        if not rid or rid not in state["row_map"]:
            return
        tv.selection_set(rid)
        m = tk.Menu(root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        m.add_command(label=tr("Inspeccionar / Ver XML…", "Inspect / View XML…"), command=_inspect)
        m.add_command(label=tr("Verificar desactivación…", "Verify disabled state…"), command=_verify_selected)
        m.add_command(label=tr("Abrir ubicación", "Open location"), command=_open_loc)
        m.add_separator()
        m.add_command(label=tr("Ejecutar ahora", "Run now"), command=lambda: _task_action("run"))
        m.add_command(label=tr("Habilitar", "Enable"), command=lambda: _task_action("enable"))
        m.add_command(label=tr("Deshabilitar", "Disable"), command=lambda: _task_action("disable"))
        cur_t = state["row_map"].get(rid)
        if cur_t and (on_toggle_disabled_forever or on_toggle_persistent):
            tk_key = f"task:{cur_t['full_path']}"
            m.add_separator()
            if on_toggle_disabled_forever and not cur_t.get("shielded"):
                is_df = tk_key in get_disabled_forever()
                m.add_command(
                    label=tr("Desactivar 'Deshabilitar para siempre'", "Disable 'Disabled Forever'") if is_df else tr("Deshabilitar para siempre (Auto-Rebloqueo)", "Disable Forever (Auto-Reblock)"),
                    command=lambda ct=cur_t: (on_toggle_disabled_forever(ct), _render()),
                )
            if on_toggle_persistent:
                is_pw = tk_key in get_persistent()
                m.add_command(
                    label=tr("Quitar 'Persistente de Windows'", "Unmark 'Windows Persistent'") if is_pw else tr("Marcar como Persistente de Windows…", "Mark as Windows Persistent…"),
                    command=lambda ct=cur_t: (on_toggle_persistent(ct), _render()),
                )
        m.add_separator()
        m.add_command(label=tr("Eliminar…", "Delete…"), command=lambda: _task_action("delete"))
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    search_var.trace_add("write", lambda *_: _render())
    cb_folder.bind("<<ComboboxSelected>>", lambda *_: _render())
    cb_flt.bind("<<ComboboxSelected>>", lambda *_: _render())
    tv.bind("<Double-1>", _inspect)
    tv.bind("<Button-3>", _on_rc)
    return scan_tasks
