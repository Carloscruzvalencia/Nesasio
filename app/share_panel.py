import json
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from discovery_store import (
    GITHUB_REPO,
    build_github_issue_url,
    submit_github_issue_api,
)
from panels import (
    ACCENT,
    BG,
    BORDER,
    DANGER,
    DIM,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    WARN,
    apply_window_icon,
    make_btn,
)


def _create_share_window(root, base_dir):
    win = tk.Toplevel(root)
    win.title("Compartir catálogo con Nesasio (GitHub)")
    win.configure(bg=BG)
    apply_window_icon(win, base_dir)
    win.update_idletasks()
    w = min(820, max(680, win.winfo_screenwidth() - 80))
    h = min(640, max(520, win.winfo_screenheight() - 100))
    sx = max(0, (win.winfo_screenwidth() - w) // 2)
    sy = max(0, (win.winfo_screenheight() - h) // 2)
    win.geometry(f"{w}x{h}+{sx}+{sy}")
    win.minsize(680, 500)

    hdr = tk.Frame(win, bg=SURFACE, padx=16, pady=12)
    hdr.pack(fill="x")
    tk.Label(hdr, text="Compartir servicios y tareas en GitHub (Voluntario)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
    tk.Label(
        hdr,
        text=f"Repositorio destino: {GITHUB_REPO}  ·  Privacidad: sin usuario, sin nombre de PC, sin IP, sin rutas ni SIDs.",
        bg=SURFACE, fg=OK, font=("Segoe UI", 9),
    ).pack(anchor="w", pady=(2, 0))
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")
    return win


def _build_share_controls(win, only_new_var, tag_var):
    opts = tk.Frame(win, bg=BG, padx=16, pady=10)
    opts.pack(fill="x")

    row1 = tk.Frame(opts, bg=BG)
    row1.pack(fill="x")
    tk.Checkbutton(
        row1, text="Solo nuevos (no presentes aún en el catálogo de Nesasio)",
        variable=only_new_var, bg=BG, fg=TEXT, selectcolor=SURFACE,
        activebackground=BG, activeforeground=TEXT, font=("Segoe UI", 9), cursor="hand2",
    ).pack(side="left")
    lbl_counts = tk.Label(row1, text="", bg=BG, fg=MUTED, font=("Consolas", 9))
    lbl_counts.pack(side="right")

    row2 = tk.Frame(opts, bg=BG)
    row2.pack(fill="x", pady=(8, 0))
    tk.Label(row2, text="Etiqueta opcional (ej. Lenovo, MSI, Asus):", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 8))
    tk.Entry(
        row2, textvariable=tag_var, bg=SURFACE, fg=TEXT, insertbackground=TEXT,
        relief="flat", width=26, font=("Segoe UI", 9),
        highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1,
    ).pack(side="left", ipady=3)
    tk.Label(row2, text="(se sanitiza automáticamente; puedes dejarlo vacío)", bg=BG, fg=DIM, font=("Segoe UI", 8)).pack(side="left", padx=(8, 0))

    tk.Label(win, text="Vista previa exacta de los datos que se compartirán (100 % auditable):", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold"), padx=16).pack(anchor="w")
    txt_wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    txt_wrap.pack(fill="both", expand=True, padx=16, pady=(4, 8))
    txt = tk.Text(txt_wrap, bg=SURFACE, fg=TEXT, font=("Consolas", 9), wrap="none", relief="flat", padx=10, pady=8, highlightthickness=0)
    vsb = ttk.Scrollbar(txt_wrap, orient="vertical", command=txt.yview, style="Dark.Vertical.TScrollbar")
    txt.configure(yscrollcommand=vsb.set)
    txt.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    return lbl_counts, txt


def _build_api_box(win, token_var, remember_tok_var, on_submit):
    api_box = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
    api_box.pack(fill="x", padx=16, pady=(0, 8))
    tk.Label(api_box, text="Envío directo sin navegador (opcional · GitHub Personal Access Token):", bg=SURFACE, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w")
    api_row = tk.Frame(api_box, bg=SURFACE)
    api_row.pack(fill="x", pady=(4, 0))
    tk.Entry(
        api_row, textvariable=token_var, show="*", bg=BG, fg=TEXT, insertbackground=TEXT,
        relief="flat", width=36, font=("Consolas", 9),
        highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1,
    ).pack(side="left", ipady=3, padx=(0, 8))
    tk.Checkbutton(
        api_row, text="Guardar en config local", variable=remember_tok_var,
        bg=SURFACE, fg=MUTED, selectcolor=BG, activebackground=SURFACE, activeforeground=TEXT,
        font=("Segoe UI", 8), cursor="hand2",
    ).pack(side="left", padx=(0, 8))
    btn_api = make_btn(api_row, "Subir directo (API)", on_submit, "neutral", 10, 3, 8)
    btn_api.pack(side="right")
    lbl_api_status = tk.Label(api_box, text="", bg=SURFACE, fg=MUTED, font=("Segoe UI", 8))
    lbl_api_status.pack(anchor="w", pady=(4, 0))
    return btn_api, lbl_api_status


def _ensure_payload_ready(win, state):
    p = state["payload"]
    if not p:
        return False
    c = p.get("counts", {})
    if c.get("services", 0) + c.get("scheduled_tasks", 0) == 0:
        messagebox.showinfo(
            "Sin elementos nuevos",
            "No hay servicios ni tareas nuevas para compartir con el filtro actual.\n"
            "Puedes desmarcar 'Solo nuevos' o pulsar antes 'Detectar activos'.",
            parent=win,
        )
        return False
    return True


def _run_api_submit(win, state, token_var, remember_tok_var, cfg, save_cfg_fn, btn_api, lbl_api_status):
    if not _ensure_payload_ready(win, state):
        return
    tok = token_var.get().strip()
    if not tok:
        messagebox.showwarning("Token requerido", "Introduce un GitHub Personal Access Token o usa 'Subir a GitHub (navegador)'.", parent=win)
        return
    if isinstance(cfg, dict) and save_cfg_fn:
        cfg["github_token"] = tok if remember_tok_var.get() else ""
        save_cfg_fn(cfg)
    btn_api.config(state="disabled")
    lbl_api_status.config(text="Subiendo catálogo sanitizado a GitHub...", fg=MUTED)
    payload_copy = dict(state["payload"])

    def _worker():
        ok, msg = submit_github_issue_api(payload_copy, tok)

        def _ui():
            if not win.winfo_exists():
                return
            btn_api.config(state="normal")
            lbl_api_status.config(text=f"Publicado en GitHub: {msg}" if ok else msg, fg=OK if ok else DANGER)
            if ok and msg.startswith("http") and messagebox.askyesno("Publicado en GitHub", f"Catálogo subido correctamente:\n{msg}\n\n¿Abrir el Issue en el navegador?", parent=win):
                webbrowser.open(msg)

        win.after(0, _ui)

    threading.Thread(target=_worker, daemon=True).start()


def open_share_catalog_panel(root, base_dir, build_payload_fn, cfg=None, save_cfg_fn=None):
    """Modal voluntario para revisar y subir a GitHub servicios y tareas sanitizados (sin datos privados)."""
    win = _create_share_window(root, base_dir)
    only_new_var = tk.BooleanVar(value=True)
    tag_var = tk.StringVar(value="")
    saved_token = (cfg or {}).get("github_token", "") if isinstance(cfg, dict) else ""
    token_var = tk.StringVar(value=saved_token)
    remember_tok_var = tk.BooleanVar(value=bool(saved_token))
    lbl_counts, txt = _build_share_controls(win, only_new_var, tag_var)
    state = {"payload": None, "json_str": ""}

    def _refresh_preview(*_args):
        payload = build_payload_fn(device_tag=tag_var.get(), only_new=only_new_var.get())
        state["payload"] = payload
        state["json_str"] = json.dumps(payload, indent=2, ensure_ascii=False)
        c = payload.get("counts", {})
        n_s, n_t = c.get("services", 0), c.get("scheduled_tasks", 0)
        lbl_counts.config(text=f"Servicios: {n_s}  ·  Tareas: {n_t}", fg=OK if (n_s + n_t) > 0 else WARN)
        txt.config(state="normal")
        txt.delete("1.0", "end")
        txt.insert("1.0", state["json_str"])
        txt.config(state="disabled")

    def _copy_json():
        win.clipboard_clear()
        win.clipboard_append(state["json_str"])
        win.update()
        lbl_api_status.config(text="JSON sanitizado copiado al portapapeles.", fg=OK)

    def _save_json():
        if not _ensure_payload_ready(win, state):
            return
        fp = filedialog.asksaveasfilename(parent=win, title="Guardar catálogo sanitizado", defaultextension=".json", initialfile="nesasio_catalog_contribution.json", filetypes=[("JSON", "*.json")])
        if not fp:
            return
        try:
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(state["json_str"])
            lbl_api_status.config(text=f"Guardado en: {fp}", fg=OK)
        except OSError as exc:
            messagebox.showerror("Error al guardar", str(exc), parent=win)

    def _open_github_browser():
        if not _ensure_payload_ready(win, state):
            return
        url, truncated, _ = build_github_issue_url(state["payload"])
        win.clipboard_clear()
        win.clipboard_append(state["json_str"])
        win.update()
        webbrowser.open(url)
        msg = "GitHub abierto en el navegador. El JSON completo está en el portapapeles: pégalo con Ctrl+V en el Issue." if truncated else "GitHub abierto en el navegador con los datos pre-rellenados. Revisa y pulsa 'Submit new issue'."
        lbl_api_status.config(text=msg, fg=WARN if truncated else OK)

    btn_api, lbl_api_status = _build_api_box(
        win, token_var, remember_tok_var,
        lambda: _run_api_submit(win, state, token_var, remember_tok_var, cfg, save_cfg_fn, btn_api, lbl_api_status),
    )
    foot = tk.Frame(win, bg=SURFACE, padx=16, pady=10)
    foot.pack(side="bottom", fill="x")
    tk.Frame(win, bg=BORDER, height=1).pack(side="bottom", fill="x")
    make_btn(foot, "Copiar JSON", _copy_json, "neutral", 10, 5, 9).pack(side="left", padx=(0, 6))
    make_btn(foot, "Guardar JSON...", _save_json, "neutral", 10, 5, 9).pack(side="left")
    make_btn(foot, "Subir a GitHub (navegador)", _open_github_browser, "primary", 14, 5, 9).pack(side="right")
    make_btn(foot, "Cerrar", win.destroy, "neutral", 10, 5, 9).pack(side="right", padx=(0, 8))
    only_new_var.trace_add("write", _refresh_preview)
    tag_var.trace_add("write", _refresh_preview)
    _refresh_preview()
