import threading
import tkinter as tk
from tkinter import ttk

from i18n import tr
from panels import (
    ACCENT,
    BG,
    BORDER,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
)
from proc_inspect import (
    find_processes_using_module,
    format_cpu_pct,
    get_process_cmdline,
    get_process_modules,
    verify_file_signature,
)


def open_process_inspector(root, row, svcs_by_pid=None, icon_img=None):
    """Abre el Inspector detallado de un proceso (cmdline, firma Authenticode, servicios y DLLs)."""
    pid = int(row.get("pid") or 0)
    exe = row.get("exe") or "-"
    win = tk.Toplevel(root)
    win.title(f"Inspector — {row.get('proc', '')} (PID {pid})")
    win.configure(bg=BG)
    win.geometry("760x580")
    win.minsize(600, 440)

    hdr = tk.Frame(win, bg=SURFACE, padx=14, pady=10)
    hdr.pack(fill="x")
    if icon_img is not None:
        tk.Label(hdr, image=icon_img, bg=SURFACE).pack(side="left", padx=(0, 8))
    title_box = tk.Frame(hdr, bg=SURFACE)
    title_box.pack(side="left", fill="x", expand=True)
    tk.Label(title_box, text=f"{row.get('proc', '')}  ·  PID {pid}  (PPID {row.get('ppid', 0)})", bg=SURFACE, fg=TEXT, font=("Segoe UI", 11, "bold")).pack(anchor="w")
    sub = " · ".join(x for x in (row.get("desc", ""), row.get("company", "")) if x) or row.get("ptype_label", "")
    tk.Label(title_box, text=sub, bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")
    lbl_sig = tk.Label(hdr, text=tr("Firma: verificando…", "Signature: verifying…"), bg=SURFACE, fg=WARN, font=("Segoe UI", 9, "bold"))
    lbl_sig.pack(side="right", padx=(8, 0))

    info_box = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    info_box.pack(fill="x", padx=12, pady=(8, 6))

    def _kv(parent, label, value, row_idx, col_idx=0):
        tk.Label(parent, text=label, bg=SURFACE, fg=MUTED, font=("Segoe UI", 8, "bold"), anchor="w").grid(row=row_idx, column=col_idx * 2, sticky="w", padx=(0, 6), pady=1)
        lbl = tk.Label(parent, text=value, bg=SURFACE, fg=TEXT, font=("Consolas", 9), anchor="w", justify="left", wraplength=580 if col_idx == 0 else 240)
        lbl.grid(row=row_idx, column=col_idx * 2 + 1, sticky="w", padx=(0, 14), pady=1)
        return lbl

    grid = tk.Frame(info_box, bg=SURFACE)
    grid.pack(fill="x")
    _kv(grid, tr("Tipo:", "Type:"), row.get("ptype_label", "-"), 0, 0)
    _kv(grid, tr("Estado:", "State:"), row.get("state", "-"), 0, 1)
    _kv(grid, "CPU:", format_cpu_pct(row.get("cpu", 0.0)), 1, 0)
    _kv(grid, tr("Hilos / Handles:", "Threads / Handles:"), f"{row.get('threads', 0)} / {row.get('handles', 0):,}", 1, 1)
    _kv(grid, "Private Bytes:", f"{row.get('priv_mb', 0.0):.1f} MB", 2, 0)
    _kv(grid, "Working Set:", f"{row.get('ws_mb', 0.0):.1f} MB", 2, 1)

    extra_grid = tk.Frame(info_box, bg=SURFACE)
    extra_grid.pack(fill="x", pady=(4, 0))
    _kv(extra_grid, tr("Ruta:", "Path:"), exe, 0, 0)
    lbl_cmd = _kv(extra_grid, tr("Línea cmd:", "Cmdline:"), tr("Leyendo…", "Reading…") if pid > 4 else tr("(proceso del kernel)", "(kernel process)"), 1, 0)
    hosted = (svcs_by_pid or {}).get(pid, [])
    if hosted:
        _kv(extra_grid, tr("Servicios:", "Services:"), ", ".join(hosted), 2, 0)

    # Panel de módulos / DLLs
    mhdr = tk.Frame(win, bg=BG)
    mhdr.pack(fill="x", padx=12, pady=(4, 4))
    lbl_mod_count = tk.Label(mhdr, text=tr("DLLs / Módulos cargados: escaneando…", "Loaded DLLs / Modules: scanning…"), bg=BG, fg=TEXT, font=("Segoe UI", 9, "bold"))
    lbl_mod_count.pack(side="left")
    mod_filter = tk.StringVar()
    tk.Entry(mhdr, textvariable=mod_filter, bg=SURFACE, fg=TEXT, insertbackground=TEXT, relief="flat", width=22, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="right", ipady=2)
    tk.Label(mhdr, text=tr("Filtrar:", "Filter:"), bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="right", padx=(0, 6))

    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 10))
    tv = ttk.Treeview(wrap, columns=("mod", "path"), show="headings", style="Dark.Treeview")
    tv.heading("mod", text=tr("Módulo", "Module"))
    tv.heading("path", text=tr("Ruta completa", "Full path"))
    tv.column("mod", width=190, anchor="w")
    tv.column("path", width=510, anchor="w")
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    tv.tag_configure("e", background=BG, foreground=MUTED)
    tv.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)

    mods_cache = []

    def _render_mods(*_a):
        if not win.winfo_exists():
            return
        q = mod_filter.get().strip().lower()
        tv.delete(*tv.get_children())
        shown = 0
        for mname, mpath in mods_cache:
            if q and q not in mname.lower() and q not in mpath.lower():
                continue
            tv.insert("", "end", values=(mname, mpath), tags=("e" if shown % 2 == 0 else "o",))
            shown += 1
        lbl_mod_count.config(text=tr(f"DLLs / Módulos cargados: {shown} de {len(mods_cache)}", f"Loaded DLLs / Modules: {shown} of {len(mods_cache)}"))

    mod_filter.trace_add("write", _render_mods)

    def _copy_cmd():
        txt = lbl_cmd.cget("text")
        if txt:
            win.clipboard_clear()
            win.clipboard_append(txt)

    ftr = tk.Frame(win, bg=SURFACE, padx=12, pady=8)
    ftr.pack(fill="x")
    make_btn(ftr, tr("Copiar línea cmd", "Copy cmdline"), _copy_cmd, "neutral", 10, 3, 9).pack(side="left")
    make_btn(ftr, tr("Cerrar", "Close"), win.destroy, "primary", 12, 3, 9).pack(side="right")

    def _bg():
        sig = verify_file_signature(exe)
        cmd = get_process_cmdline(pid) if pid > 4 else tr("(proceso del kernel)", "(kernel process)")
        mods = get_process_modules(pid, max_items=300) if pid > 4 else []

        def _ui():
            if not win.winfo_exists():
                return
            sig_fg = OK if sig == "Firmada (OK)" else (WARN if "N/A" in sig else "#F87171")
            lbl_sig.config(text=tr(f"Firma: {sig}", f"Signature: {sig}"), fg=sig_fg)
            lbl_cmd.config(text=cmd or tr("(no disponible / requiere Admin o proceso protegido)", "(unavailable / requires Admin or protected process)"))
            mods_cache.clear()
            mods_cache.extend(mods)
            _render_mods()

        root.after(0, _ui)

    threading.Thread(target=_bg, daemon=True).start()


def open_module_finder(root, get_raw_procs_fn, on_jump_pid=None):
    """Buscador '¿Quién usa este archivo/DLL?' estilo Find Handle or DLL de Process Explorer."""
    win = tk.Toplevel(root)
    win.title(tr("Buscar DLL / Módulo cargado en procesos", "Find DLL / Loaded Module"))
    win.configure(bg=BG)
    win.geometry("760x440")
    win.minsize(560, 320)

    top = tk.Frame(win, bg=SURFACE, padx=12, pady=10)
    top.pack(fill="x")
    tk.Label(top, text=tr("Nombre de DLL o ruta:", "DLL name or path:"), bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 8))
    q_var = tk.StringVar()
    ent = tk.Entry(top, textvariable=q_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=30, font=("Segoe UI", 9), highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1)
    ent.pack(side="left", ipady=3, padx=(0, 8))
    lbl_stat = tk.Label(top, text=tr("Ej.: nvml.dll, sqlite3, webview2, boom", "e.g. nvml.dll, sqlite3, webview2"), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9))

    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(8, 8))
    tv = ttk.Treeview(wrap, columns=("pid", "proc", "mod", "path"), show="headings", style="Dark.Treeview")
    for cid, h, w in (("pid", "PID", 65), ("proc", tr("Proceso", "Process"), 160), ("mod", tr("Módulo", "Module"), 170), ("path", tr("Ruta completa", "Full path"), 330)):
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor="w")
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    tv.tag_configure("e", background=BG, foreground=MUTED)
    tv.tag_configure("o", background=ZEBRA_ALT, foreground=MUTED)

    def _run_search(*_a):
        needle = q_var.get().strip()
        if not needle:
            lbl_stat.config(text=tr("Introduce un texto para buscar.", "Enter text to search."), fg=WARN)
            return
        lbl_stat.config(text=tr(f"Escaneando módulos para '{needle}'…", f"Scanning modules for '{needle}'…"), fg=ACCENT)
        tv.delete(*tv.get_children())
        raw_procs = get_raw_procs_fn()

        def _worker():
            hits = find_processes_using_module(needle, raw_procs)

            def _ui():
                if not win.winfo_exists():
                    return
                tv.delete(*tv.get_children())
                for idx, (pid, pname, mname, mpath) in enumerate(hits):
                    tv.insert("", "end", iid=f"{pid}:{idx}", values=(pid, pname, mname, mpath), tags=("e" if idx % 2 == 0 else "o",))
                lbl_stat.config(
                    text=(
                        tr(f"{len(hits)} coincidencia(s) encontrada(s)", f"{len(hits)} match(es) found")
                        if hits
                        else tr("Sin coincidencias en procesos accesibles", "No matches in accessible processes")
                    ),
                    fg=OK if hits else WARN,
                )

            root.after(0, _ui)

        threading.Thread(target=_worker, daemon=True).start()

    make_btn(top, tr("Buscar", "Search"), _run_search, "primary", 10, 3, 9).pack(side="left", padx=(0, 10))
    lbl_stat.pack(side="left")
    ent.bind("<Return>", _run_search)
    ent.focus_set()

    def _jump(_e=None):
        sel = tv.selection()
        if not sel or not on_jump_pid:
            return
        vals = tv.item(sel[0], "values")
        if vals:
            try:
                on_jump_pid(int(vals[0]), str(vals[1]))
            except ValueError:
                return

    tv.bind("<Double-1>", _jump)
    ftr = tk.Frame(win, bg=SURFACE, padx=12, pady=8)
    ftr.pack(fill="x")
    if on_jump_pid:
        make_btn(ftr, tr("Ir al proceso", "Go to process"), _jump, "neutral", 10, 3, 9).pack(side="left")
    make_btn(ftr, tr("Cerrar", "Close"), win.destroy, "neutral", 10, 3, 9).pack(side="right")
