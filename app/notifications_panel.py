"""Panel y almacén de notificaciones en vivo (reactivaciones, intentos de inicio y errores)."""

import threading
import time
import tkinter as tk
from tkinter import ttk

from i18n import tr
from panels import (
    ACCENT,
    BG,
    BORDER,
    DANGER,
    ELEVATED,
    MUTED,
    OK,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    apply_window_icon,
    make_btn,
)

_MAX_ITEMS = 300
_DEDUP_SEC = 15.0

_KIND_META = {
    "reenabled": ("Reactivado", "Re-enabled", WARN, "#292111"),
    "start_attempt": ("Intento inicio", "Start attempt", "#F97316", "#2A1B12"),
    "error": ("Error / Permisos", "Error / Perms", DANGER, "#2C1216"),
    "info": ("Aviso", "Info", ACCENT, "#162030"),
}


class NotificationStore:
    """Buffer circular thread-safe con deduplicación temporal de notificaciones."""

    def __init__(self, max_items=_MAX_ITEMS, dedup_sec=_DEDUP_SEC):
        self._lock = threading.Lock()
        self._items = []
        self._last_seen = {}
        self._max_items = max_items
        self._dedup_sec = dedup_sec
        self._on_change = None

    def set_listener(self, cb):
        self._on_change = cb

    def push(self, kind, target, message, force=False):
        now_m = time.monotonic()
        key = (kind, str(target or "").lower(), str(message or "")[:60].lower())
        with self._lock:
            if not force and (now_m - self._last_seen.get(key, 0.0) < self._dedup_sec):
                return False
            self._last_seen[key] = now_m
            self._items.insert(0, {
                "ts": time.strftime("%H:%M:%S"),
                "kind": kind if kind in _KIND_META else "info",
                "target": str(target or ""),
                "message": str(message or ""),
                "read": False,
            })
            if len(self._items) > self._max_items:
                del self._items[self._max_items:]
            cb = self._on_change
        if cb:
            try:
                cb()
            except tk.TclError:
                pass
        return True

    def unread_count(self):
        with self._lock:
            return sum(1 for x in self._items if not x["read"])

    def snapshot(self, kind_filter="all"):
        with self._lock:
            if kind_filter == "all":
                return [dict(x) for x in self._items]
            return [dict(x) for x in self._items if x["kind"] == kind_filter]

    def mark_all_read(self):
        with self._lock:
            for x in self._items:
                x["read"] = True
            cb = self._on_change
        if cb:
            try:
                cb()
            except tk.TclError:
                pass

    def clear(self):
        with self._lock:
            self._items.clear()
            self._last_seen.clear()
            cb = self._on_change
        if cb:
            try:
                cb()
            except tk.TclError:
                pass


def build_notifications_tab(parent, store):
    """Construye la pestaña embebida 'Notificaciones' junto a Rendimiento / Auditoría / Tareas."""
    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    bar.pack(fill="x", padx=12, pady=(8, 8))
    tk.Label(
        bar, text=tr("Notificaciones en vivo", "Live Notifications"),
        bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold"),
    ).pack(side="left", padx=(0, 12))

    filter_map = [
        (tr("Todas", "All"), "all"),
        (tr("Reactivados", "Re-enabled"), "reenabled"),
        (tr("Intentos inicio", "Start attempts"), "start_attempt"),
        (tr("Errores / Permisos", "Errors / Perms"), "error"),
    ]
    flt_var = tk.StringVar(value=filter_map[0][0])
    cb = ttk.Combobox(bar, textvariable=flt_var, state="readonly", width=18, values=[k for k, _ in filter_map], style="Dark.TCombobox")
    cb.pack(side="left")

    lbl_cnt = tk.Label(bar, text="0", bg=ELEVATED, fg=MUTED, font=("Consolas", 9), padx=8, pady=3)
    lbl_cnt.pack(side="left", padx=(8, 0))

    tframe = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    tframe.pack(fill="both", expand=True, padx=12, pady=(0, 10))
    tv = ttk.Treeview(tframe, columns=("ts", "kind", "target", "msg"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [
        ("ts", tr("Hora", "Time"), 78, "center"),
        ("kind", tr("Tipo", "Type"), 130, "center"),
        ("target", tr("Servicio / Tarea", "Service / Task"), 240, "w"),
        ("msg", tr("Detalle", "Detail"), 480, "w"),
    ]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc, minwidth=60)
    vsb = ttk.Scrollbar(tframe, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    for k, (_es, _en, fg, bg) in _KIND_META.items():
        tv.tag_configure(k, foreground=fg, background=bg)
    tv.tag_configure("read_e", foreground=MUTED, background=BG)
    tv.tag_configure("read_o", foreground=MUTED, background=ZEBRA_ALT)

    def _current_kind():
        cur = flt_var.get()
        for lbl, code in filter_map:
            if lbl == cur:
                return code
        return "all"

    def _refresh():
        if not parent.winfo_exists():
            return
        rows = store.snapshot(_current_kind())
        tv.delete(*tv.get_children())
        for idx, r in enumerate(rows):
            meta = _KIND_META.get(r["kind"], _KIND_META["info"])
            klbl = tr(meta[0], meta[1])
            tag = r["kind"] if not r["read"] else ("read_e" if idx % 2 == 0 else "read_o")
            tv.insert("", "end", values=(r["ts"], klbl, r["target"], r["message"]), tags=(tag,))
        lbl_cnt.config(text=tr(f"{len(rows)} evento(s)", f"{len(rows)} event(s)"), fg=OK if not store.unread_count() else WARN)

    def _copy_selected(_e=None):
        sel = tv.selection()
        if not sel:
            return
        vals = tv.item(sel[0], "values")
        if len(vals) >= 3:
            parent.clipboard_clear()
            parent.clipboard_append(str(vals[2]))

    cb.bind("<<ComboboxSelected>>", lambda _e: _refresh())
    tv.bind("<Double-1>", _copy_selected)
    make_btn(bar, tr("Limpiar", "Clear"), lambda: (store.clear(), _refresh()), "neutral", 8, 3, 9).pack(side="right", padx=(4, 0))
    make_btn(bar, tr("Marcar leídas", "Mark read"), lambda: (store.mark_all_read(), _refresh()), "neutral", 9, 3, 9).pack(side="right", padx=(4, 0))
    make_btn(bar, tr("Actualizar", "Refresh"), _refresh, "primary", 9, 3, 9).pack(side="right")

    _refresh()
    return _refresh


def open_notifications_window(root, store, base_dir):
    """Abre la ventana del panel de notificaciones (compatibilidad; reutiliza instancia)."""
    existing = getattr(root, "_nesasio_notif_win", None)
    if existing is not None:
        try:
            if existing.winfo_exists():
                existing.deiconify()
                existing.lift()
                existing.focus_force()
                return existing
        except tk.TclError:
            pass

    win = tk.Toplevel(root)
    win.title(tr("Notificaciones — Nesasio", "Notifications — Nesasio"))
    win.configure(bg=BG)
    win.geometry("780x440")
    win.minsize(560, 300)
    apply_window_icon(win, base_dir)
    root._nesasio_notif_win = win
    store.mark_all_read()
    build_notifications_tab(win, store)
    return win
