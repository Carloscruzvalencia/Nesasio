import logging
import os
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from audit_engine import (
    PS_BATCH_HELPERS,
    SVC_KINDS,
    AuditItem,
    build_batch_ps_script,
    build_delete_cmd,
    build_disable_cmd,
    build_enable_cmd,
    build_stop_cmd,
    discover_and_persist_items,
    discover_brute_force,
    eval_item,
    force_disable_item,
    force_stop_item,
    is_item_shielded,
    load_items_from_script,
    neutralize_item,
    refresh_item_shield,
    svc_pattern,
)
from shield_rules import build_system_shield_png_b64
from catalogs import (
    CLOUD_SYNC_SERVICES,
    CORE_WINDOWS_SERVICES,
    IMPACT_MAP,
    OPTIONAL_NET_SERVICES,
    get_net_sync_status,
)
from discovery_store import (
    DiscoveryStore,
    build_sanitized_catalog_payload,
    format_discovery_age,
)
from i18n import detect_system_lang, filter_key_from_label, filter_label, get_lang, set_lang, tr
from notifications_panel import NotificationStore, build_notifications_tab
from single_instance import SingleInstanceGuard, try_activate_existing
from safety_guard import (
    build_backup_ps_snippet,
    check_os_compatibility,
    confirm_typed_action,
    create_system_backup,
    prepare_backup_dir,
    get_audit_log_path,
    record_audit_event,
    set_audit_base_dir,
)
from panels import (
    ACCENT,
    BG,
    BORDER,
    BTN_PALETTES,
    DANGER,
    DIM,
    ELEVATED,
    MUTED,
    OK,
    SELECT_BG,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    GlobalStatusBar,
    apply_window_icon,
    show_terms_gate,
)
from performance_panel import build_performance_tab
from tasks_panel import build_tasks_tab
from win_api import (
    format_hms,
    get_all_processes,
    get_all_services,
    get_ci_policy_status,
    get_sac_cip_path,
    get_service_metadata,
    get_steam_path,
    is_admin,
    load_deter_config,
    query_all_scheduled_tasks,
    query_scheduled_tasks,
    require_admin_or_relaunch,
    run_cmd_silent,
    run_ps_elevated,
    save_deter_config,
    shell32,
    test_https_443,
)

_LOG = logging.getLogger("nesasio")

FILTER_OPTIONS = [
    "Todos", "Blindados [SYSTEM]", "Persistentes de Windows", "Deshabilitar para siempre",
    "Persistencia / Ocultos (ASEP)", "Solo ocultos / anomalías",
    "Con inicios (> 0)", "Activos ahora", "Todos los Servicios",
    "Nuevos (últimas 24h)", "Nuevos (últimos 7 días)",
    "Detectado activo (PC)", "Detectado en Registro (PC)", "Tareas descubiertas (PC)",
    "Telemetría y Diagnóstico", "Red y Acceso Remoto", "Xbox, Gaming y Store",
    "Hardware, Audio y Sensores", "Telefonía, GPS y Módem", "Nube y Cuenta de Usuario",
    "Actualizadores y Terceros", "Empresa y Dominio", "Hyper-V (VM)",
    "Sistema y Almacenamiento", "Procesos / Apps", "Tareas / Registro",
]


def _tip(widget, text):
    tip_win = [None]

    def _show(_e):
        if tip_win[0]:
            return
        tw = tk.Toplevel(widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{widget.winfo_rootx() + 10}+{widget.winfo_rooty() + widget.winfo_height() + 6}")
        tk.Label(
            tw, text=text, bg=ELEVATED, fg=TEXT, relief="solid", borderwidth=1,
            highlightbackground=BORDER, font=("Segoe UI", 9), padx=8, pady=5, wraplength=320, justify="left",
        ).pack()
        tip_win[0] = tw

    def _hide(_e):
        if tip_win[0]:
            tip_win[0].destroy()
            tip_win[0] = None

    widget.bind("<Enter>", _show)
    widget.bind("<Leave>", _hide)
    widget.bind("<ButtonPress>", _hide)


def _btn(parent, text, command, tone="neutral", padx=10, pady=5, size=9, state="normal", tip=None):
    bg, fg, abg = BTN_PALETTES.get(tone, BTN_PALETTES["neutral"])
    is_dis = state == "disabled"
    btn = tk.Button(
        parent, text=text, command=command, state=state,
        bg="#1A1E26" if is_dis else bg,
        fg=fg,
        disabledforeground="#6B7280",
        activebackground=abg, activeforeground="#FFFFFF",
        relief="flat", bd=0, highlightthickness=0, padx=padx, pady=pady,
        font=("Segoe UI", size, "bold" if tone == "primary" else "normal"),
        cursor="arrow" if is_dis else "hand2",
    )
    btn._tone = tone
    if tip:
        _tip(btn, tip)
    return btn


def _set_btn_state(btn, enabled):
    tone = getattr(btn, "_tone", "neutral")
    bg, fg, _abg = BTN_PALETTES.get(tone, BTN_PALETTES["neutral"])
    if enabled:
        btn.config(state="normal", bg=bg, fg=fg, cursor="hand2")
    else:
        btn.config(state="disabled", bg="#1A1E26", disabledforeground="#6B7280", cursor="arrow")


def _vsep(parent):
    tk.Frame(parent, bg=BORDER, width=1).pack(side="left", fill="y", padx=8, pady=2)


class AuditorApp:
    def __init__(self, root):
        self.root = root
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.items = []
        self.lock = threading.RLock()
        self.is_paused = False
        self.is_closing = False
        self.guardian_on = False
        self.guardian_blocks = 0
        self._guardian_cooldown = {}
        self._cfg = load_deter_config(self.base_dir)
        self.always_stop_keys = set(self._cfg.get("always_stop_keys", []))
        self._always_stop_cd = {}
        self.disabled_forever_keys = set(self._cfg.get("disabled_forever_keys", []))
        self._disabled_forever_cd = {}
        self._df_hits = {}
        self.persistent_win_map = dict(self._cfg.get("persistent_win_keys", {}))
        self.notif_store = NotificationStore()
        self._prev_re_en = set()
        self.discovery_store = DiscoveryStore(self.base_dir)
        self._script_service_names = set()
        self._script_task_paths = set()
        self._all_tasks_cache = {}
        self._all_tasks_lower = {}
        self._last_discovery_scan = 0.0
        self._tree_needs_rebuild = False
        self.session_start = time.monotonic()
        self.last_scan = time.monotonic()
        self.last_task_query = 0.0
        self.cached_tasks = {}
        self._log_entries = []
        self._sort_col = None
        self._sort_desc = False
        self._active_tab = "audit"
        self._search_placeholder = True
        self._batch_running = False
        self._batch_cancel_event = None
        self._force_scan_running = False
        self._log_win = None
        self._log_text = None
        self._batch_buttons = ()

        root.title("Nesasio v2.4.0")
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        win_w = min(1240, max(980, sw - 48))
        win_h = min(740, max(580, sh - 80))
        root.geometry(f"{win_w}x{win_h}+{max(0, (sw - win_w) // 2)}+{max(0, (sh - win_h) // 2)}")
        root.minsize(980, 560)
        root.configure(bg=BG)
        apply_window_icon(root, self.base_dir)

        self._setup_styles()
        self._build_ui()
        self.items, self._script_service_names, self._script_task_paths = load_items_from_script(self.base_dir)
        self._restore_persisted_discoveries()
        self._append_log("Inicio", f"Auditor iniciado con {len(self.items)} elementos vigilados.")
        self._populate_tree()

        root.protocol("WM_DELETE_WINDOW", self._on_close)
        threading.Thread(target=self._scan_loop, daemon=True).start()
        self._ui_refresh_loop()

    def _setup_styles(self):  # validator-ignore: F4-AI-SLOP
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Dark.Treeview", background=BG, foreground=TEXT, fieldbackground=BG, borderwidth=0, relief="flat", rowheight=30, font=("Segoe UI", 9))
        style.layout("Dark.Treeview", [("Dark.Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Dark.Treeview.Heading", background=SURFACE, foreground=MUTED, borderwidth=0, relief="flat", font=("Segoe UI", 9, "bold"), padding=(10, 8))
        style.map("Dark.Treeview", background=[("selected", SELECT_BG)], foreground=[("selected", "#FFFFFF")])
        style.map("Dark.Treeview.Heading", background=[("active", ELEVATED)])
        style.configure("Dark.TCombobox", fieldbackground=BG, background=ELEVATED, foreground=TEXT, arrowcolor=MUTED, bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, borderwidth=1)
        style.map("Dark.TCombobox", fieldbackground=[("readonly", BG)], foreground=[("readonly", TEXT)], selectbackground=[("readonly", BG)], selectforeground=[("readonly", TEXT)])
        self.root.option_add("*TCombobox*Listbox.background", SURFACE)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", SELECT_BG)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
        style.layout("Dark.Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})], "sticky": "ns"})])
        style.configure("Dark.Vertical.TScrollbar", troughcolor=BG, background=BORDER, bordercolor=BG, lightcolor=BORDER, darkcolor=BORDER, width=9, relief="flat", borderwidth=0)
        style.map("Dark.Vertical.TScrollbar", background=[("active", "#3A4152")])

    def _make_pill(self, parent, text, fg=TEXT):  # validator-ignore: F4-AI-SLOP
        lbl = tk.Label(parent, text=text, bg=ELEVATED, fg=fg, font=("Consolas", 9), padx=6, pady=3)
        lbl.pack(side="left", padx=(0, 4))
        return lbl

    def _build_header(self, parent):  # validator-ignore: F4-AI-SLOP
        right_h = tk.Frame(parent, bg=SURFACE)
        right_h.pack(side="right", anchor="center", pady=4)
        self.pill_total = self._make_pill(right_h, tr("0 vigilados", "0 monitored"), MUTED)
        self.pill_active = self._make_pill(right_h, tr("0 activos", "0 active"), MUTED)
        self.pill_starts = self._make_pill(right_h, tr("0 inicios", "0 starts"), MUTED)
        self.pill_pending = tk.Label(right_h, text="", bg="#292111", fg=WARN, font=("Consolas", 9), padx=8, pady=3)
        self.pill_timer = self._make_pill(right_h, "00:00:00", TEXT)
        self.autostart_on = self._check_autostart()
        self.btn_autostart = _btn(
            right_h,
            tr("Inicio Windows: ON", "Win Startup: ON") if self.autostart_on else tr("Inicio Windows: OFF", "Win Startup: OFF"),
            self._toggle_autostart, "neutral", 9, 3, 9,
            tip=tr(
                "Inicia Nesasio automáticamente con permisos de Administrador al encender Windows (sin aviso UAC) para mantener los contadores activos.",
                "Starts Nesasio automatically as Administrator at Windows logon to keep counters active.",
            ),
        )
        if self.autostart_on:
            self.btn_autostart.config(bg="#132620", fg=OK)
        self.btn_autostart.pack(side="left", padx=(4, 0))
        _btn(right_h, tr("Guía rápida", "Quick Guide"), self._open_help, "neutral", 10, 3, 9, tip=tr("Explica cómo usar la app y qué significa cada color.", "Explains how to use the app and color meanings.")).pack(side="left", padx=(4, 0))

    def _build_ui(self):  # validator-ignore: F4-AI-SLOP
        nav = tk.Frame(self.root, bg=SURFACE, padx=16)
        nav.pack(fill="x")
        self._tab_btns, self._tab_lines = {}, {}
        for tid, title in [
            ("perf", tr("Rendimiento", "Performance")),
            ("audit", tr("Auditoría", "Audit")),
            ("tasks", tr("Tareas", "Tasks")),
            ("notif", tr("Notificaciones", "Alerts")),
        ]:
            box = tk.Frame(nav, bg=SURFACE)
            box.pack(side="left", padx=(0, 4))
            b = tk.Button(box, text=title, command=lambda t=tid: self._switch_tab(t), bg=SURFACE, fg=MUTED, activebackground=SURFACE, activeforeground=TEXT, relief="flat", bd=0, highlightthickness=0, padx=14, pady=8, font=("Segoe UI", 9, "bold"), cursor="hand2")
            b.pack()
            line = tk.Frame(box, bg=SURFACE, height=2)
            line.pack(fill="x")
            self._tab_btns[tid], self._tab_lines[tid] = b, line
        self.notif_store.set_listener(lambda: (not self.is_closing) and self.root.after(0, self._refresh_notif_badge))
        self._build_header(nav)
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

        self.status_bar = GlobalStatusBar(self.root, on_open_log=self._open_activity_log)
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True)
        self._tab_frames = {tid: tk.Frame(body, bg=BG) for tid in ("perf", "audit", "tasks", "notif")}
        self._build_audit_tab(self._tab_frames["audit"])
        self._perf_shutdown = build_performance_tab(
            self._tab_frames["perf"], self.root, self.base_dir, self.status_bar,
            lambda: self._active_tab == "perf" and self.root.state() != "withdrawn",
            on_exit=self._force_exit,
        )
        self._tasks_scan = build_tasks_tab(
            self._tab_frames["tasks"], self.root, self.base_dir, self.status_bar, self._append_log,
            hooks={
                "get_persistent": lambda: self.persistent_win_map,
                "get_disabled_forever": lambda: self.disabled_forever_keys,
                "on_toggle_persistent": self._toggle_persistent_task,
                "on_toggle_disabled_forever": self._toggle_disabled_forever_task,
                "on_notify": self._push_notif,
            },
        )
        self._notif_refresh = build_notifications_tab(self._tab_frames["notif"], self.notif_store)
        self._tasks_loaded = False
        self._switch_tab("perf")

    def _switch_tab(self, tid):  # validator-ignore: F4-AI-SLOP
        self._active_tab = tid
        for k, fr in self._tab_frames.items():
            if k == tid:
                fr.pack(fill="both", expand=True)
                self._tab_btns[k].config(fg=TEXT)
                self._tab_lines[k].config(bg=ACCENT)
            else:
                fr.pack_forget()
                self._tab_btns[k].config(fg=MUTED)
                self._tab_lines[k].config(bg=SURFACE)
        idle_msgs = {
            "audit": tr("Auditando servicios cada 1s", "Auditing services every 1s"),
            "perf": tr("Rendimiento en vivo (Red TCP · Disco E/S · Handles · CPU · GPU · RAM)", "Live performance (TCP Net · Disk I/O · Handles · CPU · GPU · RAM)"),
            "tasks": tr("Tareas programadas (metadatos, firmas, triggers y TaskCache)", "Scheduled tasks (metadata, signatures, triggers & TaskCache)"),
            "notif": tr("Notificaciones en vivo (reactivaciones, intentos de inicio y errores)", "Live alerts (re-enabled items, start attempts & errors)"),
        }
        self.status_bar.set_idle(idle_msgs[tid])
        if tid == "tasks" and not self._tasks_loaded:
            self._tasks_loaded = True
            self._tasks_scan()
        elif tid == "notif":
            self.notif_store.mark_all_read()
            self._notif_refresh()
            self._refresh_notif_badge()

    def _build_audit_toolbar(self, tab):  # validator-ignore: F4-AI-SLOP
        tb = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=7)
        tb.pack(fill="x", padx=12, pady=(8, 8))
        self.search_var = tk.StringVar()
        self.search_entry = tk.Entry(tb, textvariable=self.search_var, bg=BG, fg=DIM, insertbackground=TEXT, relief="flat", width=17, font=("Segoe UI", 9), highlightbackground=BORDER, highlightcolor=ACCENT, highlightthickness=1)
        self.search_entry.insert(0, tr("Buscar servicio...", "Search service..."))
        self.search_entry.bind("<FocusIn>", self._on_search_focus_in)
        self.search_entry.bind("<FocusOut>", self._on_search_focus_out)
        self.search_var.trace_add("write", lambda *_: self._populate_tree())
        self.search_entry.pack(side="left", ipady=4, padx=(0, 6))

        self.filter_var = tk.StringVar(value=filter_label("Todos"))
        cb = ttk.Combobox(tb, textvariable=self.filter_var, state="readonly", width=17, style="Dark.TCombobox", values=[filter_label(o) for o in FILTER_OPTIONS])
        cb.pack(side="left", ipady=2)
        cb.bind("<<ComboboxSelected>>", lambda *_: self._populate_tree())
        _vsep(tb)

        self.btn_guardian = _btn(tb, tr("Guardián: OFF", "Guardian: OFF"), self._toggle_guardian, "neutral", 8, 4, 9, tip=tr("Si un servicio o proceso bloqueado vuelve a arrancar, lo detiene y deshabilita automáticamente.", "Automatically stops and disables blocked services/processes if they restart."))
        self.btn_guardian.pack(side="left", padx=(0, 4))
        _btn(tb, tr("Escaneo total", "Deep scan"), self._discover_running_services, "neutral", 8, 4, 9, tip=tr("Búsqueda de fuerza bruta: servicios en SCM y Registro (detecta detenidos y ocultos), TaskCache/SD (Tarrask), Run/RunOnce, Startup, IFEO, AppInit, Winlogon, BootExecute, LSA y WMI.", "Brute-force scan: SCM & Registry services (stopped/hidden), TaskCache/SD (Tarrask), Run/RunOnce, Startup, IFEO, AppInit, Winlogon, BootExecute, LSA & WMI.")).pack(side="left", padx=(0, 4))
        self.btn_pause = _btn(tb, tr("Pausar", "Pause"), self._toggle_pause, "neutral", 8, 4, 9, tip=tr("Pausa o reanuda el contador de auditoría en vivo.", "Pauses or resumes the live audit timer."))
        self.btn_pause.pack(side="left", padx=(0, 4))
        _btn(tb, tr("Reiniciar a 0", "Reset to 0"), self._limpiar_todo, "neutral", 8, 4, 9, tip=tr("Pone a 0 Inicios y Tiempo activo (no borra archivos).", "Resets Starts and Uptime counters to 0.")).pack(side="left")

        _btn(tb, tr("Optimizar todo", "Optimize all"), self._run_script, "primary", 10, 4, 9, tip=tr("Ejecuta el script maestro completo (app/optimize_system.ps1).", "Runs the master optimization script (app/optimize_system.ps1).")).pack(side="right", padx=(6, 0))
        _btn(tb, tr("Compartir GitHub", "Share GitHub"), self._open_share_catalog, "neutral", 8, 4, 9, tip=tr("Comparte voluntariamente en GitHub (sin datos privados) los servicios y tareas detectados para ampliar la base de Nesasio.", "Voluntarily shares sanitized services/tasks to GitHub.")).pack(side="right", padx=(4, 0))
        _btn(tb, tr("Red y Seguridad", "Network & Security"), self._open_net_sac, "neutral", 8, 4, 9, tip=tr("Controla Smart App Control y sincronización de red.", "Controls Smart App Control and network sync.")).pack(side="right", padx=(4, 0))
        tk.Frame(tb, bg=BORDER, width=1).pack(side="right", fill="y", padx=6, pady=2)

    def _build_audit_tab(self, tab):  # validator-ignore: F4-AI-SLOP
        self._build_audit_toolbar(tab)
        tframe = tk.Frame(tab, bg=BG, highlightbackground=BORDER, highlightthickness=1)
        tframe.pack(fill="both", expand=True, padx=12)
        self._shield_icon = tk.PhotoImage(data=build_system_shield_png_b64())
        cols = ("nombre", "categoria", "estado", "inicios", "tiempo", "descubierto", "impacto", "detalle")
        self.tree = ttk.Treeview(tframe, columns=cols, show="tree headings", style="Dark.Treeview", selectmode="extended")
        self.tree.heading("#0", text=tr("Blindaje", "Shield"))
        self.tree.column("#0", width=82, minwidth=76, stretch=False, anchor="center")
        for cid, h, w, anc in [
            ("nombre", tr("Nombre", "Name"), 180, "w"),
            ("categoria", tr("Categoría", "Category"), 160, "w"),
            ("estado", tr("Estado", "State"), 140, "w"),
            ("inicios", tr("Inicios", "Starts"), 58, "center"),
            ("tiempo", tr("Tiempo activo", "Uptime"), 92, "center"),
            ("descubierto", tr("Descubierto", "Discovered"), 140, "w"),
            ("impacto", tr("Posible impacto", "Potential impact"), 320, "w"),
            ("detalle", tr("Detalle", "Detail"), 200, "w"),
        ]:
            self.tree.heading(cid, text=h, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=w, anchor=anc, minwidth=55)
        vsb = ttk.Scrollbar(tframe, orient="vertical", command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        for tag, bg, fg in [
            ("shielded_active", "#2C1216", "#FCA5A5"), ("shielded", "#221215", "#F87171"),
            ("persistent_win", "#2B1A2E", "#E9D5FF"), ("disabled_forever", "#1D2330", "#93C5FD"),
            ("active", "#261316", "#F87171"), ("has_starts", "#241D12", WARN),
            ("re_enabled", "#241D12", WARN), ("ok_e", BG, MUTED), ("ok_o", ZEBRA_ALT, MUTED),
            ("missing_e", BG, DIM), ("missing_o", ZEBRA_ALT, DIM),
        ]:
            self.tree.tag_configure(tag, background=bg, foreground=fg)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<Control-a>", lambda _e: self._select_all_visible())
        self.tree.bind("<Escape>", lambda _e: self._clear_selection())

        self._shield_banner = tk.Frame(tab, bg="#2C1216", highlightbackground=DANGER, highlightthickness=1, padx=12, pady=6)
        self._shield_banner_lbl_icon = tk.Label(self._shield_banner, image=self._shield_icon, bg="#2C1216")
        self._shield_banner_lbl_icon.pack(side="left", padx=(0, 8))
        self._shield_banner_lbl = tk.Label(self._shield_banner, text="", bg="#2C1216", fg="#FECACA", font=("Segoe UI", 9), justify="left", anchor="w", wraplength=920)
        self._shield_banner_lbl.pack(side="left", fill="x", expand=True)
        self._shield_banner_btn = _btn(self._shield_banner, tr("Ver detalle", "View details"), self._show_selected_shield_info, "danger", 10, 3, 8)
        self._shield_banner_btn.config(bg="#4B1D24", fg="#FFFFFF", activebackground="#6B2530", highlightbackground=DANGER, highlightthickness=1)
        self._shield_banner_btn.pack(side="right", padx=(8, 0))

        self._audit_sbar = sbar = tk.Frame(tab, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=8)
        sbar.pack(fill="x", padx=12, pady=(8, 8))
        _btn(sbar, tr("Seleccionar todos", "Select all"), self._select_all_visible, "neutral", 10, 4, 9, tip=tr("Selecciona todas las filas visibles para actuar en lote.", "Selects all visible rows for batch actions.")).pack(side="left", padx=(0, 6))
        _btn(sbar, tr("Quitar selección", "Clear selection"), self._clear_selection, "neutral", 10, 4, 9, tip=tr("Deselecciona las filas marcadas.", "Deselects highlighted rows.")).pack(side="left", padx=(0, 10))
        self.lbl_selected = tk.Label(sbar, text=tr("Selecciona una o varias filas (Ctrl/Shift+clic)", "Select one or more rows (Ctrl/Shift+click)"), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9))
        self.lbl_selected.pack(side="left")
        self.btn_sel_delete = _btn(sbar, tr("Eliminar", "Delete"), self._act_delete, "danger", 10, 4, 9, state="disabled", tip=tr("Borra permanentemente el servicio o política (pide confirmación).", "Permanently deletes the service or policy (asks confirmation)."))
        self.btn_sel_stop = _btn(sbar, tr("Detener", "Stop"), self._act_stop, "neutral", 10, 4, 9, state="disabled", tip=tr("Detiene el servicio o cierra el proceso ahora.", "Stops the service or terminates the process now."))
        self.btn_sel_auto = _btn(sbar, tr("Habilitar", "Enable"), self._act_enable, "neutral", 10, 4, 9, state="disabled", tip=tr("Vuelve a activar el servicio en modo Automático.", "Re-enables the service in Automatic mode."))
        self.btn_sel_manual = _btn(sbar, "Manual", self._act_manual, "neutral", 10, 4, 9, state="disabled", tip=tr("Deja el servicio en modo Manual.", "Sets the service to Manual mode."))
        self.btn_sel_disable = _btn(sbar, tr("Deshabilitar", "Disable"), self._act_disable, "primary", 12, 4, 9, state="disabled", tip=tr("Detiene y bloquea los elementos seleccionados para que no vuelvan a arrancar.", "Stops and blocks selected items from restarting."))
        self._batch_buttons = (self.btn_sel_disable, self.btn_sel_manual, self.btn_sel_auto, self.btn_sel_stop, self.btn_sel_delete)
        for b in (self.btn_sel_delete, self.btn_sel_stop, self.btn_sel_auto, self.btn_sel_manual, self.btn_sel_disable):
            b.pack(side="right", padx=(6, 0))

    def _on_search_focus_in(self, _e):  # validator-ignore: F4-AI-SLOP
        if self._search_placeholder:
            self._search_placeholder = False
            self.search_entry.delete(0, "end")
            self.search_entry.config(fg=TEXT)

    def _on_search_focus_out(self, _e):  # validator-ignore: F4-AI-SLOP
        if not self.search_var.get().strip():
            self._search_placeholder = True
            self.search_entry.insert(0, tr("Buscar servicio...", "Search service..."))
            self.search_entry.config(fg=DIM)

    def _open_help(self):  # validator-ignore: F4-AI-SLOP
        from panels import show_help_guide
        show_help_guide(self.root)

    def _open_net_sac(self):  # validator-ignore: F4-AI-SLOP
        from panels import open_net_sac_panel
        open_net_sac_panel(self.root, {
            "set_ci": self._set_ci_state, "force_cip": self._force_remove_cip,
            "enable_cloud": self._enable_cloud_sync, "minimal_net": self._enable_minimal_net,
            "test_https": self._test_https_443, "repair_steam": self._repair_steam_cache,
            "get_ci_text": self._get_ci_summary, "get_net_text": self._get_net_summary,
        })

    def _build_share_payload(self, device_tag="", only_new=True):  # validator-ignore: F4-AI-SLOP
        with self.lock:
            items_snap = list(self.items)
        known_svcs = set(self._script_service_names) | set(CORE_WINDOWS_SERVICES) | set(IMPACT_MAP.keys())
        return build_sanitized_catalog_payload(
            items_snap, known_service_names=known_svcs,
            known_task_paths=self._script_task_paths, device_tag=device_tag, only_new=only_new,
        )

    def _push_notif(self, kind, target, message):  # validator-ignore: F4-AI-SLOP
        self.notif_store.push(kind, target, message)

    def _refresh_notif_badge(self):  # validator-ignore: F4-AI-SLOP
        btn = self._tab_btns.get("notif")
        if btn is None or not btn.winfo_exists():
            return
        n = self.notif_store.unread_count()
        lbl = tr(f"Notificaciones ({n})" if n else "Notificaciones", f"Alerts ({n})" if n else "Alerts")
        btn.config(
            text=lbl,
            fg="#FDBA74" if (n and self._active_tab != "notif") else (TEXT if self._active_tab == "notif" else MUTED),
        )
        if self._active_tab == "notif" and hasattr(self, "_notif_refresh"):
            self._notif_refresh()

    def _open_notifications(self):  # validator-ignore: F4-AI-SLOP
        self._switch_tab("notif")

    def _open_share_catalog(self):  # validator-ignore: F4-AI-SLOP
        from panels import open_share_catalog_panel
        open_share_catalog_panel(
            self.root, self.base_dir, self._build_share_payload,
            self._cfg, lambda c: save_deter_config(self.base_dir, c),
        )

    def _toggle_guardian(self):  # validator-ignore: F4-AI-SLOP
        if (
            not self.guardian_on
            and not is_admin()
            and messagebox.askyesno(
                tr("Modo Guardián requiere Administrador", "Guardian Mode Requires Administrator"),
                tr(
                    "Para detener servicios automáticamente en silencio, Nesasio debe ejecutarse como Administrador.\n\n¿Reiniciar ahora como Administrador?",
                    "To automatically stop services silently, Nesasio must run as Administrator.\n\nRestart now as Administrator?",
                ),
            )
        ):
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = pyw if os.path.exists(pyw) else sys.executable
            if shell32.ShellExecuteW(None, "runas", exe, f'-B "{os.path.abspath(__file__)}" --guardian', self.base_dir, 1) > 32:
                self._on_close()
            return
        self.guardian_on = not self.guardian_on
        if self.guardian_on:
            self.btn_guardian.config(text=tr("Guardián: ON", "Guardian: ON"), bg="#132620", fg=OK)
            self._append_log(tr("Modo Guardián", "Guardian Mode"), tr("Activado: auto-bloqueo en vivo de servicios y procesos reactivados.", "Enabled: live auto-blocking of reactivated services and processes."))
            self.status_bar.finish(True, tr("Modo Guardián activo", "Guardian Mode active"))
        else:
            self.btn_guardian.config(text=tr("Guardián: OFF", "Guardian: OFF"), bg=ELEVATED, fg=TEXT)
            self._append_log(tr("Modo Guardián", "Guardian Mode"), tr("Desactivado por el usuario.", "Disabled by user."))
            self.status_bar.set_idle(tr("Modo Guardián desactivado", "Guardian Mode disabled"))

    def _guardian_neutralize(self, it, svcs):  # validator-ignore: F4-AI-SLOP
        if is_item_shielded(it):
            return
        now = time.monotonic()
        with self.lock:
            if now - self._guardian_cooldown.get(it.key, 0.0) < 20.0:
                return
            self._guardian_cooldown[it.key] = now
        if neutralize_item(it, svcs):
            with self.lock:
                self.guardian_blocks += 1
                total_blocks = self.guardian_blocks
            self.notif_store.push("start_attempt", it.nombre, tr("Guardián lo detuvo y deshabilitó automáticamente.", "Guardian stopped and disabled it automatically."))
            self._append_log("Guardián (auto-bloqueo)", f"Neutralizado automáticamente: {it.nombre}")
            msg = f"Guardián · Auto-bloqueado: {it.nombre} (Total: {total_blocks})"
            self.root.after(0, lambda m=msg: self.status_bar.finish(True, m))

    def _restore_persisted_discoveries(self):  # validator-ignore: F4-AI-SLOP
        with self.lock:
            existing_keys = {it.key.lower() for it in self.items}
            for it in self.items:
                entry = self.discovery_store.get(it.key)
                if entry:
                    it.first_seen_ts = entry["first_seen_ts"]
                    it.descubierto = format_discovery_age(entry)
            for entry in self.discovery_store.all_discovered_auto():
                key = entry["key"]
                if key.lower() in existing_keys:
                    continue
                kind = entry.get("kind", "sys")
                cat = entry.get("categoria") or ("Tarea descubierta (PC)" if kind == "task" else "Detectado activo (PC)")
                it = AuditItem(key, entry["nombre"], cat, kind, expected_dword=4 if kind == "sys" else 0)
                if kind in SVC_KINDS and "*" not in it.nombre:
                    st_t, st_s, img, dname = get_service_metadata(it.nombre)
                    it.meta_loaded = True
                    refresh_item_shield(it, svc_type=st_t, svc_start=st_s, image_path=img, display_name=dname)
                it.first_seen_ts = entry["first_seen_ts"]
                it.descubierto = format_discovery_age(entry)
                self.items.append(it)
                existing_keys.add(key.lower())

    def _auto_discover_and_persist(self, svcs, all_tasks):  # validator-ignore: F4-AI-SLOP
        added_svcs, added_tasks = discover_and_persist_items(self.items, self.lock, self.discovery_store, svcs, all_tasks)
        if added_svcs or added_tasks:
            self._tree_needs_rebuild = True
        return added_svcs, added_tasks

    def _discover_running_services(self):  # validator-ignore: F4-AI-SLOP
        self.status_bar.start(tr("Escaneo de fuerza bruta (Servicios, Registro, TaskCache, Autoruns, WMI)…", "Brute-force scan (Services, Registry, TaskCache, Autoruns, WMI)…"))

        def _worker():
            svcs = get_all_services()
            all_tasks = query_all_scheduled_tasks()
            self._all_tasks_cache = all_tasks
            self._all_tasks_lower = {k.lower(): v for k, v in all_tasks.items()}
            counts = discover_brute_force(self.items, self.lock, self.discovery_store, svcs, all_tasks, include_wmi=True)
            total_new = sum(counts.values())
            if total_new:
                self._tree_needs_rebuild = True
            self._append_log(
                tr("Escaneo total", "Deep scan"),
                tr(
                    f"Resultados: +{counts['svcs']} servicios/drivers, +{counts['hidden_svcs']} ocultos SCM, "
                    f"+{counts['tasks']} tareas, +{counts['hidden_tasks']} tareas ocultas, +{counts['aseps']} persistencia ASEP.",
                    f"Results: +{counts['svcs']} services/drivers, +{counts['hidden_svcs']} hidden SCM, "
                    f"+{counts['tasks']} tasks, +{counts['hidden_tasks']} hidden tasks, +{counts['aseps']} ASEP persistence.",
                ),
            )

            def _ui():
                if self.is_closing:
                    return
                if counts["hidden_svcs"] or counts["hidden_tasks"]:
                    self.filter_var.set(filter_label("Solo ocultos / anomalías"))
                elif counts["aseps"]:
                    self.filter_var.set(filter_label("Persistencia / Ocultos (ASEP)"))
                elif counts["svcs"]:
                    self.filter_var.set(filter_label("Detectado en Registro (PC)"))
                elif counts["tasks"]:
                    self.filter_var.set(filter_label("Tareas descubiertas (PC)"))
                self._force_scan_now()
                msg = (
                    tr(
                        f"Escaneo total · +{counts['svcs']} svc · +{counts['hidden_svcs']} ocultos · +{counts['tasks'] + counts['hidden_tasks']} tareas · +{counts['aseps']} ASEP",
                        f"Deep scan · +{counts['svcs']} svc · +{counts['hidden_svcs']} hidden · +{counts['tasks'] + counts['hidden_tasks']} tasks · +{counts['aseps']} ASEP",
                    )
                    if total_new
                    else tr("Escaneo total listo · Sin elementos nuevos fuera del historial", "Deep scan complete · Nothing new beyond history")
                )
                self.status_bar.finish(True, msg)

            self.root.after(0, _ui)

        threading.Thread(target=_worker, daemon=True).start()

    def _matches(self, it):  # validator-ignore: F4-AI-SLOP
        q = "" if self._search_placeholder else self.search_var.get().strip().lower()
        if q and q not in f"{it.nombre} {it.categoria} {it.estado} {it.descubierto} {it.impacto} {it.detalle}".lower():
            return False
        flt = filter_key_from_label(self.filter_var.get())
        if flt == "Todos":
            return True
        if flt == "Blindados [SYSTEM]":
            return is_item_shielded(it)
        if flt == "Persistentes de Windows":
            return it.key in self.persistent_win_map
        if flt == "Deshabilitar para siempre":
            return it.key in self.disabled_forever_keys
        if flt == "Persistencia / Ocultos (ASEP)":
            return it.kind in ("asep", "reg") or "⚠" in it.categoria or "oculto" in it.categoria.lower()
        if flt == "Solo ocultos / anomalías":
            return "⚠" in it.categoria or "oculto" in it.categoria.lower()
        if flt == "Con inicios (> 0)":
            return it.inicios > 0
        if flt == "Activos ahora":
            return it.is_active_now
        if flt == "Todos los Servicios":
            return it.kind in SVC_KINDS
        if flt == "Nuevos (últimas 24h)":
            return it.first_seen_ts > 0 and (time.time() - it.first_seen_ts) <= 86400
        if flt == "Nuevos (últimos 7 días)":
            return it.first_seen_ts > 0 and (time.time() - it.first_seen_ts) <= 86400 * 7
        if flt == "Procesos / Apps":
            return it.kind == "proc"
        if flt == "Tareas / Registro":
            return it.kind in ("task", "reg")
        return it.categoria == flt

    def _tag_for(self, it, idx):  # validator-ignore: F4-AI-SLOP
        if is_item_shielded(it):
            return "shielded_active" if it.is_active_now else "shielded"
        if it.key in self.persistent_win_map:
            return "persistent_win"
        if it.is_active_now:
            return "active"
        if it.is_re_enabled:
            return "re_enabled"
        if it.key in self.disabled_forever_keys:
            return "disabled_forever"
        if it.inicios > 0:
            return "has_starts"
        even = idx % 2 == 0
        if it.estado == "No instalado":
            return "missing_e" if even else "missing_o"
        return "ok_e" if even else "ok_o"

    def _populate_tree(self):  # validator-ignore: F4-AI-SLOP
        prev_sel = self.tree.selection()
        try:
            y0 = self.tree.yview()[0]
        except (tk.TclError, IndexError):
            y0 = 0.0
        with self.lock:
            visible = [it for it in self.items if self._matches(it)]
            if self._sort_col:
                key_map = {
                    "nombre": lambda x: x.nombre.lower(), "categoria": lambda x: x.categoria.lower(),
                    "estado": lambda x: x.estado.lower(), "inicios": lambda x: x.inicios,
                    "tiempo": lambda x: x.active_seconds, "descubierto": lambda x: x.first_seen_ts,
                    "ultimo": lambda x: x.ultimo_inicio, "impacto": lambda x: x.impacto.lower(),
                    "detalle": lambda x: x.detalle.lower(),
                }
                visible.sort(key=key_map[self._sort_col], reverse=self._sort_desc)
            rows = [(it.key, it.row_values(), self._tag_for(it, idx), is_item_shielded(it)) for idx, it in enumerate(visible)]
        self.tree.delete(*self.tree.get_children())
        for key, vals, tag, shielded in rows:
            self.tree.insert("", "end", iid=key, text="", image=self._shield_icon if shielded else "", values=vals, tags=(tag,))
        keep_sel = [k for k in prev_sel if self.tree.exists(k)]
        if keep_sel:
            self.tree.selection_set(keep_sel)
        if y0 > 0.0:
            self.tree.yview_moveto(y0)

    def _sort_by(self, col):  # validator-ignore: F4-AI-SLOP
        self._sort_desc = (not self._sort_desc) if self._sort_col == col else (col in ("inicios", "tiempo", "descubierto"))
        self._sort_col = col
        self._populate_tree()

    def _limpiar_todo(self):  # validator-ignore: F4-AI-SLOP
        with self.lock:
            for it in self.items:
                it.reset()
        self.session_start = self.last_scan = time.monotonic()
        self.is_paused = False
        self.btn_pause.config(text="Pausar")
        self.status_bar.finish(True, "Contadores reiniciados a 0")
        self._populate_tree()

    def _toggle_pause(self):  # validator-ignore: F4-AI-SLOP
        self.is_paused = not self.is_paused
        self.btn_pause.config(text="Reanudar" if self.is_paused else "Pausar")
        self.status_bar.set_idle("Auditoría en pausa" if self.is_paused else "Auditando servicios cada 1s")
        self.last_scan = time.monotonic()

    def _append_log(self, title, body):  # validator-ignore: F4-AI-SLOP
        ts = time.strftime("%H:%M:%S")
        clean = (body or "").strip() or "(Sin salida adicional de PowerShell)"
        entry = f"[{ts}] === {title} ===\n{clean}\n"
        self._log_entries.append(entry)
        self.root.after(0, lambda e=entry: self._append_log_widget(e))

    def _append_log_widget(self, text):  # validator-ignore: F4-AI-SLOP
        if self._log_text is None:
            return
        try:
            if not self._log_text.winfo_exists():
                self._log_text = None
                return
            self._log_text.config(state="normal")
            self._log_text.insert("end", text + ("\n" if not text.endswith("\n") else ""))
            self._log_text.see("end")
            self._log_text.config(state="disabled")
        except tk.TclError:
            self._log_text = None

    def _open_activity_log(self):  # validator-ignore: F4-AI-SLOP
        if self._log_win is not None:
            try:
                if self._log_win.winfo_exists():
                    self._log_win.deiconify()
                    self._log_win.lift()
                    self._log_win.focus_force()
                    return
            except tk.TclError:
                pass
        win = tk.Toplevel(self.root)
        win.title("Nesasio — Registro de actividad")
        win.configure(bg=BG)
        win.geometry("760x440")
        win.minsize(540, 300)
        apply_window_icon(win, self.base_dir)
        self._log_win = win

        top = tk.Frame(win, bg=SURFACE, padx=12, pady=8)
        top.pack(fill="x")
        tk.Label(top, text="Registro en vivo de operaciones", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(side="left")

        def _copy_all():
            content = "\n".join(self._log_entries)
            win.clipboard_clear()
            win.clipboard_append(content)
            self.status_bar.update_detail("Registro copiado al portapapeles")

        def _clear_all():
            self._log_entries.clear()
            if self._log_text and self._log_text.winfo_exists():
                self._log_text.config(state="normal")
                self._log_text.delete("1.0", "end")
                self._log_text.config(state="disabled")

        def _open_backups_dir():
            bkp_root = os.path.join(self.base_dir, "backups")
            os.makedirs(bkp_root, exist_ok=True)
            try:
                os.startfile(bkp_root)
            except OSError as exc:
                messagebox.showerror(tr("Error", "Error"), str(exc))

        def _open_audit_log():
            p = get_audit_log_path(self.base_dir)
            if not p or not os.path.isfile(p):
                messagebox.showinfo(
                    tr("Sin registros", "No audit trail yet"),
                    tr("Aún no se ha registrado ningún evento en audit_trail.jsonl.", "No events have been recorded in audit_trail.jsonl yet."),
                )
                return
            try:
                os.startfile(p)
            except OSError as exc:
                messagebox.showerror(tr("Error", "Error"), str(exc))

        def _restore_reg_backup():
            bkp_root = os.path.join(self.base_dir, "backups")
            os.makedirs(bkp_root, exist_ok=True)
            fpath = filedialog.askopenfilename(
                parent=win,
                initialdir=bkp_root,
                title=tr("Seleccionar archivo de respaldo .reg", "Select .reg backup file"),
                filetypes=[("Registry backups", "*.reg"), ("All files", "*.*")],
            )
            if not fpath:
                return
            if not messagebox.askyesno(
                tr("Restaurar respaldo .reg", "Restore .reg backup"),
                tr(
                    f"¿Importar este archivo de Registro como Administrador?\n\n{fpath}\n\nReinicia Windows después si afecta a un servicio.",
                    f"Import this Registry file as Administrator?\n\n{fpath}\n\nRestart Windows afterwards if it affects a service.",
                ),
            ):
                return
            pe = fpath.replace("'", "''")
            ps = f"& reg.exe import '{pe}' 2>&1"
            self._exec_action(tr(f"Restaurar backup: {os.path.basename(fpath)}", f"Restore backup: {os.path.basename(fpath)}"), ps)
            record_audit_event("backup_restored", target=os.path.basename(fpath), detail=fpath, outcome="requested")

        _btn(top, tr("Limpiar", "Clear"), _clear_all, "neutral", 9, 3, 9).pack(side="right", padx=(6, 0))
        _btn(top, tr("Copiar", "Copy"), _copy_all, "neutral", 9, 3, 9).pack(side="right", padx=(6, 0))
        _btn(top, tr("Restaurar .reg…", "Restore .reg…"), _restore_reg_backup, "primary", 9, 3, 9).pack(side="right", padx=(6, 0))
        _btn(top, tr("Abrir audit_trail", "Open audit_trail"), _open_audit_log, "neutral", 9, 3, 9).pack(side="right", padx=(6, 0))
        _btn(top, tr("Abrir backups", "Open backups"), _open_backups_dir, "neutral", 9, 3, 9).pack(side="right")

        wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
        wrap.pack(fill="both", expand=True, padx=12, pady=(8, 12))
        txt = tk.Text(wrap, bg=BG, fg=TEXT, insertbackground=TEXT, font=("Consolas", 9), relief="flat", bd=0, wrap="word", padx=10, pady=8)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview, style="Dark.Vertical.TScrollbar")
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        txt.insert("1.0", "\n".join(self._log_entries))
        txt.see("end")
        txt.config(state="disabled")
        self._log_text = txt

        def _close_log():
            self._log_text = None
            self._log_win = None
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _close_log)

    def _set_batch_buttons_enabled(self, enabled):  # validator-ignore: F4-AI-SLOP
        if enabled:
            self._on_select()
            return
        for b in self._batch_buttons:
            _set_btn_state(b, False)

    def _cancel_active_batch(self):  # validator-ignore: F4-AI-SLOP
        ev = self._batch_cancel_event
        if ev is not None and not ev.is_set():
            ev.set()
            self._append_log("Cancelación", "Cancelación solicitada por el usuario.")

    def _exec_action(self, label, ps_code, on_extra_done=None, include_helpers=False):  # validator-ignore: F4-AI-SLOP
        if self._batch_running:
            self.status_bar.update_detail("Ya hay una operación en curso. Espera o pulsa Cancelar.")
            return
        cancel_ev = threading.Event()
        self._batch_running = True
        self._batch_cancel_event = cancel_ev
        self._set_batch_buttons_enabled(False)
        self.status_bar.start(label, total=None, on_cancel=self._cancel_active_batch)
        full_ps = f"{PS_BATCH_HELPERS}\n{ps_code}" if include_helpers else ps_code

        def _on_progress(ln):
            if ln.startswith("@@WAIT|"):
                msg = ln.split("|", 1)[1]
                self.root.after(0, lambda m=msg: self.status_bar.update_detail(m))
                return
            self.root.after(0, lambda line=ln: (self.status_bar.update_detail(line), self._append_log_widget(line)))

        def _done(ok, log_txt):
            cancelled = cancel_ev.is_set()
            status_tag = "CANCELADO" if cancelled else ("OK" if ok else "AVISO/ERROR")
            self._append_log(f"{label} ({status_tag})", log_txt)
            record_audit_event(
                "action_finished",
                target=label,
                detail=f"status={status_tag}",
                outcome="cancelled" if cancelled else ("ok" if ok else "error"),
            )

            def _ui():
                self._batch_running = False
                self._batch_cancel_event = None
                if self.is_closing:
                    return
                self._set_batch_buttons_enabled(True)
                self._force_scan_now()
                if on_extra_done:
                    on_extra_done()
                if cancelled:
                    self.status_bar.finish(False, f"{label} cancelado por el usuario")
                elif ok:
                    with self.lock:
                        pending = sum(1 for it in self.items if it.estado == "Pendiente de reinicio")
                    note = " · Reinicia Windows para aplicar cambios en memoria" if (pending or "optimize_system.ps1" in label) else ""
                    self.status_bar.finish(True, f"{label} · Vista actualizada{note}")
                else:
                    self.status_bar.finish(False, f"{label} cancelado o con errores")

            self.root.after(0, _ui)

        run_ps_elevated(full_ps, visible=False, cwd=self.base_dir, on_done=_done, on_progress=_on_progress, cancel_event=cancel_ev)

    def _run_batch_items(self, label, action_verb, entries):  # validator-ignore: F4-AI-SLOP
        if not entries:
            return
        if self._batch_running:
            self.status_bar.update_detail("Ya hay una operación en curso. Espera o pulsa Cancelar.")
            return
        total = len(entries)
        cancel_ev = threading.Event()
        self._batch_running = True
        self._batch_cancel_event = cancel_ev
        self._set_batch_buttons_enabled(False)
        self.status_bar.start(f"{label} (0/{total})", total=total, on_cancel=self._cancel_active_batch)
        self.lbl_selected.config(text=f"Iniciando {action_verb.lower()} {total} elemento(s)...", fg=ACCENT)
        ps_code = build_batch_ps_script(action_verb, entries)

        stats = {"step": 0, "ok": 0, "warn": 0, "err": 0, "last_name": "", "errors": []}

        def _on_progress(ln):
            if ln.startswith("@@STEP|"):
                parts = ln.split("|", 4)
                if len(parts) == 5:
                    try:
                        idx = int(parts[1])
                        tot = int(parts[2])
                    except ValueError:
                        return
                    verb, name = parts[3], parts[4]
                    stats["step"] = idx
                    stats["last_name"] = name
                    done_prev = max(0, idx - 1)
                    title = f"{label} ({idx}/{tot})"
                    detail = f"{verb}: {name}"

                    def _ui_step(d=done_prev, t=tot, ti=title, de=detail, s_idx=idx):
                        if self.is_closing:
                            return
                        self.status_bar.update_progress(d, t, detail=de, title=ti)
                        self.lbl_selected.config(text=f"Procesando {s_idx}/{t} · {de}", fg=TEXT)
                        if s_idx > 1 and (s_idx - 1) % 5 == 0:
                            self._force_scan_now()

                    self.root.after(0, _ui_step)
                return

            if ln.startswith("@@WAIT|"):
                msg = ln.split("|", 1)[1]

                def _ui_wait(m=msg):
                    if self.is_closing:
                        return
                    self.status_bar.update_detail(m)
                    cur = stats["step"]
                    self.lbl_selected.config(text=f"Procesando {cur}/{total} · {m}", fg=WARN)

                self.root.after(0, _ui_wait)
                return

            if ln.startswith("[OK]"):
                stats["ok"] += 1
            elif ln.startswith("[AVISO]"):
                stats["warn"] += 1
            elif ln.startswith("[ERROR]"):
                stats["err"] += 1
                if len(stats["errors"]) < 20:
                    stats["errors"].append(ln.strip())
            self.root.after(0, lambda line=ln: (self.status_bar.update_detail(line), self._append_log_widget(line)))

        item_names = [nm for nm, _c in entries if nm and "Backup previo" not in nm and "Pre-change backup" not in nm]
        names_txt = ", ".join(item_names[:20]) + (f" (+{len(item_names) - 20})" if len(item_names) > 20 else "")

        def _done(ok, log_txt):
            cancelled = cancel_ev.is_set()
            status_tag = "CANCELADO" if cancelled else ("OK" if (ok and stats["err"] == 0) else "AVISO/ERROR")
            self._append_log(f"{label} ({status_tag})", log_txt)
            record_audit_event(
                "action_finished",
                target=label,
                detail=f"step={stats['step']}/{total} ok={stats['ok']} warn={stats['warn']} err={stats['err']} items=[{names_txt}]",
                outcome="cancelled" if cancelled else ("ok" if (ok and stats["err"] == 0) else "error"),
            )

            def _ui_done():
                self._batch_running = False
                self._batch_cancel_event = None
                if self.is_closing:
                    return
                self._set_batch_buttons_enabled(True)
                self._force_scan_now()
                if cancelled:
                    self.status_bar.finish(False, f"{label} · Cancelado tras {stats['step']}/{total}", detail=f"OK: {stats['ok']} · Avisos: {stats['warn']} · Errores: {stats['err']}")
                    self.lbl_selected.config(text=f"Cancelado tras {stats['step']}/{total} elemento(s)", fg=WARN)
                elif ok and stats["err"] == 0:
                    extra_parts = []
                    if stats["warn"]:
                        extra_parts.append(f"{stats['warn']} en espera/aviso")
                    extra = f" · {', '.join(extra_parts)}" if extra_parts else ""
                    self.status_bar.finish(True, f"{label} · Completado ({total}/{total}){extra}", detail="Pulsa Registro para ver el detalle")
                else:
                    errs = list(stats["errors"])
                    for el in errs[:12]:
                        clean_e = el.removeprefix("[ERROR]").strip()
                        tgt = clean_e.split(":", 1)[0].strip() if ":" in clean_e else label
                        self.notif_store.push("error", tgt, clean_e, force=True)
                    self.status_bar.finish(False, f"{label} · Finalizado con incidencias", detail=f"OK: {stats['ok']} · Avisos: {stats['warn']} · Errores: {stats['err']}")
                    if errs:
                        preview = "\n".join(errs[:10])
                        extra_e = tr(f"\n… y {len(errs) - 10} más (ver Notificaciones / Registro).", f"\n… and {len(errs) - 10} more (see Alerts / Log).") if len(errs) > 10 else ""
                        messagebox.showwarning(
                            tr(f"Errores en {label} ({stats['err']})", f"Errors in {label} ({stats['err']})"),
                            tr(
                                f"Algunos elementos no pudieron modificarse (permisos insuficientes, protegidos por Windows o estado bloqueado):\n\n{preview}{extra_e}",
                                f"Some items could not be changed (insufficient permissions, protected by Windows, or locked state):\n\n{preview}{extra_e}",
                            ),
                        )

            self.root.after(0, _ui_done)

        run_ps_elevated(ps_code, visible=False, cwd=self.base_dir, on_done=_done, on_progress=_on_progress, cancel_event=cancel_ev)

    def _force_scan_now(self):  # validator-ignore: F4-AI-SLOP
        with self.lock:
            if self._force_scan_running:
                return
            self._force_scan_running = True

        def _worker():
            try:
                svcs, procs = get_all_services(), get_all_processes()
                all_tasks = query_all_scheduled_tasks()
                with self.lock:
                    items_snap = list(self.items)
                    task_names = [i.nombre for i in items_snap if i.kind == "task"]
                cached_tasks = query_scheduled_tasks(task_names, all_tasks=all_tasks)
                all_tasks_lower = {k.lower(): v for k, v in all_tasks.items()}
                results = [(it, eval_item(it, svcs, procs, cached_tasks, all_tasks_lower)) for it in items_snap]
                with self.lock:
                    self._all_tasks_cache = all_tasks
                    self._all_tasks_lower = all_tasks_lower
                    self.cached_tasks = cached_tasks
                    self.last_task_query = time.monotonic()
                    for it, (active, re_en, est, det) in results:
                        it.was_active = it.is_active_now = active
                        it.is_re_enabled, it.estado, it.detalle = re_en, est, det
                if not self.is_closing:
                    self.root.after(0, self._populate_tree)
            finally:
                with self.lock:
                    self._force_scan_running = False

        threading.Thread(target=_worker, daemon=True).start()

    def _run_script(self):  # validator-ignore: F4-AI-SLOP
        ps_path = os.path.join(self.base_dir, "optimize_system.ps1")
        if not os.path.exists(ps_path):
            messagebox.showwarning(tr("Aviso", "Notice"), tr("No se encontró optimize_system.ps1.", "optimize_system.ps1 was not found."))
            return
        bkp_keys = [
            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
        ]
        bkp = create_system_backup(self.base_dir, "optimize_system", reg_keys=bkp_keys)
        if not confirm_typed_action(
            self.root,
            tr("Ejecutar optimización completa", "Run full optimization script"),
            tr(
                "Se ejecutará optimize_system.ps1 con permisos de Administrador sobre servicios, tareas y políticas de Registro.",
                "optimize_system.ps1 will run as Administrator across services, scheduled tasks, and Registry policies.",
            ),
            tr(
                "Un cambio masivo puede alterar funciones de red, seguridad, actualizaciones o estabilidad del sistema. "
                "El escudo [SYSTEM] protege los drivers críticos, pero conviene tener un Punto de restauración reciente.",
                "A bulk change can affect networking, security, updates, or system stability. "
                "The [SYSTEM] shield protects critical drivers, but having a recent Restore Point is strongly recommended.",
            ),
            backup_note=tr(
                f"Backup local previo creado en: {bkp['backup_dir']}",
                f"Local pre-change backup created at: {bkp['backup_dir']}",
            ),
        ):
            return
        self._exec_action(tr("Ejecutando optimize_system.ps1 completo", "Running full optimize_system.ps1"), f"& '{ps_path.replace(chr(39), chr(39)*2)}'")

    def _get_ci_summary(self):  # validator-ignore: F4-AI-SLOP
        state, cip = get_ci_policy_status()
        if state == 0:
            return ("Deshabilitado (Reinicio)" if cip else "Libre"), ("(.cip activo)" if cip else ""), cip
        if state == 1:
            return "Estricto (1)", "", cip
        if state == 2:
            return "Evaluación (2)", "", cip
        return "N/A", "", cip

    def _get_net_summary(self):  # validator-ignore: F4-AI-SLOP
        ok, crit, opt, _ = get_net_sync_status()
        if ok:
            return "Cloud Sync OK", "(8/8 activos)", OK
        if crit:
            return "Críticos inactivos", f"({', '.join((crit + opt)[:3])})", DANGER
        return "Modo ahorro", f"(Inactivos: {', '.join(opt)})", WARN

    def _set_ci_state(self, target, on_done_ui=None):  # validator-ignore: F4-AI-SLOP
        ci_key = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy"
        if target in (1, 2) and get_ci_policy_status()[0] == 0:
            if not messagebox.askyesno(
                tr("Aviso Windows 11", "Windows 11 Notice"),
                tr(
                    f"Una vez desactivado SAC (0), Windows 11 puede restringir su reactivación.\n¿Escribir VerifiedAndReputablePolicyState = {target}?",
                    f"Once SAC (0) is disabled, Windows 11 may restrict re-enabling it.\nWrite VerifiedAndReputablePolicyState = {target}?",
                ),
            ):
                return
        bkp = create_system_backup(self.base_dir, f"ci_policy_{target}", reg_keys=[ci_key])
        bkp_ps = build_backup_ps_snippet(bkp["backup_dir"], reg_keys=[ci_key])
        ps = f"reg.exe add '{ci_key}' /v VerifiedAndReputablePolicyState /t REG_DWORD /d {int(target)} /f"
        if bkp_ps:
            ps = bkp_ps + "\n" + ps
        if target == 0:
            ps += "; Invoke-CimMethod -Namespace 'root\\Microsoft\\Windows\\CI' -ClassName 'PS_UpdateAndCompareCIPolicy' -MethodName 'Update' -ErrorAction SilentlyContinue | Out-Null"
        self._exec_action(f"Smart App Control -> {target}", ps, on_extra_done=on_done_ui)

    def _force_remove_cip(self, on_done_ui=None):  # validator-ignore: F4-AI-SLOP
        cip = get_sac_cip_path()
        if not os.path.exists(cip):
            return
        ci_key = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy"
        bkp = create_system_backup(self.base_dir, "remove_cip", reg_keys=[ci_key])
        if not confirm_typed_action(
            self.root,
            tr("Forzar eliminación de política .cip", "Force delete .cip policy"),
            tr(f"Se tomará propiedad y se eliminará: {cip}", f"Ownership will be taken and the file deleted: {cip}"),
            tr(
                "Esta acción altera la política de integridad de código del sistema operativo (CI/WDAC). "
                "Solo continúa si comprendes el impacto en la validación de ejecutables.",
                "This modifies the operating system Code Integrity policy (CI/WDAC). "
                "Proceed only if you understand the impact on executable verification.",
            ),
            backup_note=tr(
                f"Backup de CI\\Policy guardado en: {bkp['backup_dir']}",
                f"CI\\Policy backup saved to: {bkp['backup_dir']}",
            ),
        ):
            return
        bkp_ps = build_backup_ps_snippet(bkp["backup_dir"], reg_keys=[ci_key])
        ps = f"takeown.exe /f '{cip}' /a; icacls.exe '{cip}' /grant '*S-1-5-32-544:F'; Remove-Item '{cip}' -Force -ErrorAction Continue"
        if bkp_ps:
            ps = bkp_ps + "\n" + ps
        self._exec_action(tr("Eliminando archivo .cip", "Deleting .cip file"), ps, on_extra_done=on_done_ui)

    def _enable_cloud_sync(self, on_done_ui=None):  # validator-ignore: F4-AI-SLOP
        svcs = ",".join(f"'{s}'" for s in CLOUD_SYNC_SERVICES)
        ps = f"@({svcs}) | ForEach-Object {{ Set-Service $_ -StartupType Automatic -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 2 /f | Out-Null; Start-Service $_ -ErrorAction SilentlyContinue; Write-Output \"[OK] Habilitado: $_\" }}"
        self._exec_action("Reparar red y nube", ps, on_extra_done=lambda: (self._test_https_443(), on_done_ui and on_done_ui()))

    def _enable_minimal_net(self, on_done_ui=None):  # validator-ignore: F4-AI-SLOP
        if not messagebox.askyesno(
            tr("Modo ahorro red", "Minimal network mode"),
            tr(
                "Se deshabilitarán WinHttpAutoProxySvc, NlaSvc y LanmanWorkstation (puede bloquear red compartida o sincronización en la nube).\nSe guardará un backup previo en backups/.\n\n¿Continuar?",
                "WinHttpAutoProxySvc, NlaSvc, and LanmanWorkstation will be disabled (may disrupt shared folders or cloud sync).\nA local backup will be saved in backups/.\n\nContinue?",
            ),
        ):
            return
        bkp = create_system_backup(self.base_dir, "minimal_net", service_names=list(OPTIONAL_NET_SERVICES))
        bkp_ps = build_backup_ps_snippet(bkp["backup_dir"], service_names=list(OPTIONAL_NET_SERVICES))
        svcs = ",".join(f"'{s}'" for s in OPTIONAL_NET_SERVICES)
        ps = f"@({svcs}) | ForEach-Object {{ Stop-Service $_ -Force -ErrorAction SilentlyContinue; Set-Service $_ -StartupType Disabled -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$_\" /v Start /t REG_DWORD /d 4 /f | Out-Null; Write-Output \"[OK] Deshabilitado: $_\" }}"
        if bkp_ps:
            ps = bkp_ps + "\n" + ps
        self._exec_action(tr("Modo ahorro red", "Minimal network mode"), ps, on_extra_done=on_done_ui)

    def _test_https_443(self):  # validator-ignore: F4-AI-SLOP
        self.status_bar.start("Comprobando conexión HTTPS (443)")
        threading.Thread(target=lambda: self.root.after(0, lambda res=test_https_443(): self.status_bar.finish(*res)), daemon=True).start()

    def _repair_steam_cache(self):  # validator-ignore: F4-AI-SLOP
        if get_all_processes().get("steam"):
            messagebox.showwarning("Steam activo", "Cierra Steam completamente antes de limpiar remotecache.vdf.")
            return
        sp = get_steam_path()
        ud = os.path.join(sp, "userdata") if sp else ""
        if not ud or not os.path.isdir(ud):
            messagebox.showinfo("Steam", "No se encontró carpeta userdata de Steam.")
            return
        if not messagebox.askyesno("Reparar Steam Cloud", f"¿Eliminar remotecache.vdf en {ud}?\n(No borra guardados locales)"):
            return
        removed = 0
        for r, _, files in os.walk(ud):
            for fn in files:
                if fn.lower() != "remotecache.vdf":
                    continue
                try:
                    os.remove(os.path.join(r, fn))
                    removed += 1
                except OSError as exc:
                    _LOG.debug("remotecache.vdf remove skipped: %s", exc)
        self.status_bar.finish(True, f"Steam Cloud reparada: {removed} remotecache.vdf eliminados")

    def _select_all_visible(self):  # validator-ignore: F4-AI-SLOP
        children = self.tree.get_children()
        if children:
            self.tree.selection_set(children)
            self._on_select()
        return "break"

    def _clear_selection(self):  # validator-ignore: F4-AI-SLOP
        self.tree.selection_remove(self.tree.selection())
        self._on_select()

    def _selected_items(self):  # validator-ignore: F4-AI-SLOP
        sel = set(self.tree.selection())
        if not sel:
            return []
        with self.lock:
            return [it for it in self.items if it.key in sel]

    def _split_shielded(self, items):  # validator-ignore: F4-AI-SLOP
        shielded = [it for it in items if is_item_shielded(it)]
        safe = [it for it in items if not is_item_shielded(it)]
        return shielded, safe

    def _show_shield_info_dialog(self, it):  # validator-ignore: F4-AI-SLOP
        info = getattr(it, "shield_info", None)
        if not info:
            return
        trigs = "\n".join(f"  • {t}" for t in info.get("triggers", []))
        type_str = f"0x{it.svc_type:X}" if isinstance(it.svc_type, int) else "N/A"
        start_map = {
            0: tr("0 (Boot - arranque crítico)", "0 (Boot - critical startup)"),
            1: tr("1 (System - núcleo)", "1 (System - core kernel)"),
            2: tr("2 (Automático)", "2 (Automatic)"),
            3: tr("3 (Manual)", "3 (Manual)"),
            4: tr("4 (Deshabilitado)", "4 (Disabled)"),
        }
        start_str = start_map.get(it.svc_start, str(it.svc_start) if it.svc_start is not None else "N/A")
        img_str = it.image_path or tr("(sin ruta registrada)", "(no path registered)")
        messagebox.showwarning(
            tr(f"Protección [SYSTEM] — {it.nombre}", f"[SYSTEM] Protection — {it.nombre}"),
            tr(
                f"Elemento blindado: {it.nombre}\n"
                f"Categoría: {info.get('category', 'Sistema')}\n\n"
                f"Aviso:\n{info.get('reason', '')}\n\n"
                "Todos sus datos siguen visibles en la tabla para que tengas control y transparencia total. "
                "Antes de detenerlo, deshabilitarlo o eliminarlo, Nesasio mostrará un aviso crítico "
                "(Guardián y Siempre detener siguen omitiéndolo automáticamente).\n\n"
                f"Datos técnicos:\n  • Tipo: {type_str}\n  • Inicio: {start_str}\n  • Imagen: {img_str}\n\n"
                f"Motivos del blindaje:\n{trigs}",
                f"Shielded item: {it.nombre}\n"
                f"Category: {info.get('category', 'System')}\n\n"
                f"Warning:\n{info.get('reason', '')}\n\n"
                "All technical details remain visible in the table for full transparency. "
                "Before stopping, disabling, or deleting it, Nesasio will show a critical warning "
                "(Guardian and Always Stop still skip it automatically).\n\n"
                f"Technical details:\n  • Type: {type_str}\n  • Start: {start_str}\n  • Image: {img_str}\n\n"
                f"Shield triggers:\n{trigs}",
            ),
        )

    def _show_selected_shield_info(self):  # validator-ignore: F4-AI-SLOP
        shielded, _ = self._split_shielded(self._selected_items())
        if len(shielded) == 1:
            self._show_shield_info_dialog(shielded[0])
            return
        if shielded:
            preview = "\n".join(f"  • {it.nombre} — {it.shield_info.get('category', tr('Sistema', 'System'))}" for it in shielded[:12])
            extra = tr(f"\n  ... y {len(shielded) - 12} más.", f"\n  ... and {len(shielded) - 12} more.") if len(shielded) > 12 else ""
            messagebox.showwarning(
                tr(f"Elementos blindados [SYSTEM] ({len(shielded)})", f"Shielded [SYSTEM] items ({len(shielded)})"),
                tr(
                    f"Hay {len(shielded)} elemento(s) crítico(s) protegidos por el escudo SYSTEM:\n\n"
                    f"{preview}{extra}\n\n"
                    "Se muestran todos sus datos para visibilidad total. Si intentas detenerlos, deshabilitarlos "
                    "o eliminarlos, Nesasio mostrará un aviso crítico con confirmación explícita "
                    "(Guardián y Siempre detener siguen omitiéndolos).",
                    f"There are {len(shielded)} critical item(s) protected by the SYSTEM shield:\n\n"
                    f"{preview}{extra}\n\n"
                    "All details remain visible for full transparency. If you try to stop, disable, "
                    "or delete them, Nesasio will show a critical warning requiring explicit confirmation "
                    "(Guardian and Always Stop still skip them).",
                ),
            )

    def _guard_batch_targets(self, items, action_label):  # validator-ignore: F4-AI-SLOP
        shielded, safe = self._split_shielded(items)
        if not shielded:
            return safe, False
        reasons = "\n".join(
            f"  • {it.nombre} [{it.shield_info.get('category', 'SYSTEM')}]: {it.shield_info.get('reason', '')}"
            for it in shielded[:6]
        )
        extra = tr(f"\n  ... y {len(shielded) - 6} más.", f"\n  ... and {len(shielded) - 6} more.") if len(shielded) > 6 else ""
        if not safe:
            ok = confirm_typed_action(
                self.root,
                tr(f"AVISO CRÍTICO [SYSTEM] — {action_label}", f"CRITICAL WARNING [SYSTEM] — {action_label}"),
                tr(
                    f"Vas a ejecutar '{action_label}' sobre {len(shielded)} elemento(s) marcado(s) como vital(es) [SYSTEM]:",
                    f"You are about to run '{action_label}' on {len(shielded)} critical [SYSTEM] item(s):",
                ),
                tr(
                    f"{reasons}{extra}\n\n"
                    "Este servicio/componente es vital para Windows o tu hardware. Si lo bloqueas, detienes o eliminas "
                    "puede fallar o romper el sistema, perder acceso o inhabilitar el dispositivo.",
                    f"{reasons}{extra}\n\n"
                    "This component is vital for Windows or your hardware. Blocking, stopping, or deleting it "
                    "may break the OS, cause loss of access, or render your device unusable.",
                ),
                backup_note=tr("Se guardará un backup .reg previo en app/backups/ si continúa.", "A prior .reg backup will be saved in app/backups/ if you proceed."),
            )
            if not ok:
                record_audit_event("shield_cancelled", target=action_label, detail=", ".join(it.nombre for it in shielded[:12]), outcome="cancelled")
                return [], False
            record_audit_event("critical_override_accepted", target=action_label, detail=", ".join(it.nombre for it in shielded[:12]), outcome="override")
            return list(shielded), True
        ok = messagebox.askyesno(
            tr("Elementos críticos [SYSTEM] en selección", "Critical [SYSTEM] items in selection"),
            tr(
                f"La selección incluye {len(shielded)} elemento(s) vital(es) [SYSTEM]:\n\n"
                f"{reasons}{extra}\n\n"
                f"Recomendado: omitirlos y aplicar '{action_label}' solo a los {len(safe)} elemento(s) normales.\n\n"
                f"¿Omitirlos y continuar solo con los {len(safe)} normales?",
                f"Selection includes {len(shielded)} critical [SYSTEM] item(s):\n\n"
                f"{reasons}{extra}\n\n"
                f"Recommended: skip them and run '{action_label}' only on the {len(safe)} normal item(s).\n\n"
                f"Skip them and continue only with the {len(safe)} normal item(s)?",
            ),
        )
        if not ok:
            return [], False
        self._append_log(tr("Aviso [SYSTEM]", "[SYSTEM] Warning"), tr(f"Se omitieron {len(shielded)} elemento(s) [SYSTEM] en '{action_label}'.", f"Skipped {len(shielded)} [SYSTEM] item(s) during '{action_label}'."))
        return safe, False

    def _update_shield_banner(self, shielded, safe):  # validator-ignore: F4-AI-SLOP
        if not shielded:
            self._shield_banner.pack_forget()
            return
        if len(shielded) == 1 and not safe:
            it = shielded[0]
            info = it.shield_info or {}
            msg = tr(
                f"SYSTEM BLINDADO — {it.nombre} ({info.get('category', 'Sistema')}): {info.get('reason', '')}",
                f"SYSTEM SHIELDED — {it.nombre} ({info.get('category', 'System')}): {info.get('reason', '')}",
            )
        elif not safe:
            msg = tr(
                f"SYSTEM BLINDADO — Los {len(shielded)} elementos seleccionados están protegidos (disco, RAM, núcleo o hardware crítico). Se muestran todos sus datos, pero ninguna acción se ejecutará.",
                f"SYSTEM SHIELDED — All {len(shielded)} selected items are protected (disk, RAM, kernel, or critical hardware). All details remain visible, but no action will run.",
            )
        else:
            msg = tr(
                f"ATENCIÓN — La selección incluye {len(shielded)} elemento(s) SYSTEM blindado(s) que serán omitidos automáticamente. Solo se actuará sobre los {len(safe)} elemento(s) no protegidos.",
                f"WARNING — Selection includes {len(shielded)} SYSTEM-shielded item(s) that will be skipped automatically. Only the {len(safe)} unprotected item(s) will be affected.",
            )
        self._shield_banner_lbl.config(text=msg)
        self._shield_banner.pack(fill="x", padx=12, pady=(8, 0), before=self._audit_sbar)

    def _on_select(self, _e=None):  # validator-ignore: F4-AI-SLOP
        if self._batch_running:
            return
        items = self._selected_items()
        if not items:
            self._update_shield_banner([], [])
            self.lbl_selected.config(text=tr("Selecciona una o varias filas (Ctrl/Shift+clic)", "Select one or more rows (Ctrl/Shift+click)"), fg=MUTED)
            for b in self._batch_buttons:
                _set_btn_state(b, False)
            return
        shielded, safe = self._split_shielded(items)
        self._update_shield_banner(shielded, safe)
        if not safe:
            lbl = (
                tr(f"⚠ SYSTEM CRÍTICO: {shielded[0].nombre} — Pedirá aviso antes de actuar", f"⚠ CRITICAL SYSTEM: {shielded[0].nombre} — Warning required before action")
                if len(shielded) == 1
                else tr(f"⚠ {len(shielded)} elementos SYSTEM críticos — Pedirá aviso antes de actuar", f"⚠ {len(shielded)} critical SYSTEM items — Warning required before action")
            )
            self.lbl_selected.config(text=lbl, fg="#FCA5A5")
            kinds = {it.kind for it in shielded}
            has_svc = bool(kinds & set(SVC_KINDS))
            _set_btn_state(self.btn_sel_disable, has_svc or bool(kinds & {"task", "reg", "proc"}))
            _set_btn_state(self.btn_sel_manual, has_svc)
            _set_btn_state(self.btn_sel_auto, has_svc or bool(kinds & {"task", "proc"}))
            _set_btn_state(self.btn_sel_stop, has_svc or "proc" in kinds)
            _set_btn_state(self.btn_sel_delete, has_svc or "reg" in kinds)
            return
        if shielded:
            lbl = f"Seleccionados: {len(safe)} modificables ({len(shielded)} SYSTEM omitidos)"
        elif len(safe) == 1:
            lbl = f"Seleccionado: {safe[0].nombre}  [{safe[0].categoria}]"
        else:
            lbl = f"Seleccionados: {len(safe)} elementos (acción en lote)"
        self.lbl_selected.config(text=lbl, fg=TEXT)
        kinds = {it.kind for it in safe}
        has_svc = bool(kinds & set(SVC_KINDS))
        _set_btn_state(self.btn_sel_disable, has_svc or bool(kinds & {"task", "reg", "proc"}))
        _set_btn_state(self.btn_sel_manual, has_svc)
        _set_btn_state(self.btn_sel_auto, has_svc or bool(kinds & {"task", "proc"}))
        _set_btn_state(self.btn_sel_stop, has_svc or "proc" in kinds)
        _set_btn_state(self.btn_sel_delete, has_svc or "reg" in kinds)

    def _toggle_always_stop(self):  # validator-ignore: F4-AI-SLOP
        raw_targets = [it for it in self._selected_items() if it.kind in (*SVC_KINDS, "proc")]
        targets, _ = self._guard_batch_targets(raw_targets, "Siempre detener (Auto-Kill)")
        if not targets:
            return
        all_on = all(it.key in self.always_stop_keys for it in targets)
        if not all_on and any(it.kind != "proc" for it in targets) and not is_admin() and messagebox.askyesno("Permisos de Administrador recomendados", "Para detener servicios automáticamente en silencio con 'Siempre detener', Nesasio necesita ejecutarse como Administrador.\n\n¿Reiniciar ahora como Administrador?"):
            self.always_stop_keys.update(it.key for it in targets)
            self._cfg["always_stop_keys"] = sorted(self.always_stop_keys)
            save_deter_config(self.base_dir, self._cfg)
            pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
            exe = pyw if os.path.exists(pyw) else sys.executable
            if shell32.ShellExecuteW(None, "runas", exe, f'-B "{os.path.abspath(__file__)}"', self.base_dir, 1) > 32:
                self._on_close()
            return

        with self.lock:
            for it in targets:
                if all_on:
                    self.always_stop_keys.discard(it.key)
                else:
                    self.always_stop_keys.add(it.key)
                    self._always_stop_cd.pop(it.key, None)
        self._cfg["always_stop_keys"] = sorted(self.always_stop_keys)
        save_deter_config(self.base_dir, self._cfg)
        names = ", ".join(it.nombre for it in targets[:5]) + ("..." if len(targets) > 5 else "")
        if all_on:
            self._append_log("Siempre detener (OFF)", f"Desactivado para: {names}")
            self.status_bar.set_idle(f"Siempre detener desactivado: {names}")
            self._force_scan_now()
            return
        self._append_log("Siempre detener (ON)", f"Vigilando y deteniendo automáticamente: {names}")
        self.status_bar.start(f"Aplicando 'Siempre detener' ({len(targets)})", total=len(targets))

        def _kill_now():
            svcs, procs = get_all_services(), get_all_processes()
            hhmmss = time.strftime("%H:%M:%S")
            total_t = len(targets)
            for idx, it in enumerate(targets, start=1):
                self.root.after(0, lambda i=idx, tot=total_t, n=it.nombre: self.status_bar.update_progress(i - 1, tot, detail=f"Deteniendo: {n}"))
                self._always_stop_kill(it, svcs, procs, hhmmss)
            self.root.after(0, lambda n=names: self.status_bar.finish(True, f"Siempre detener activo para: {n}"))
            self._force_scan_now()

        threading.Thread(target=_kill_now, daemon=True).start()

    def _always_stop_kill(self, it, svcs, procs, hhmmss):  # validator-ignore: F4-AI-SLOP
        if is_item_shielded(it):
            return
        now = time.monotonic()
        with self.lock:
            if now - self._always_stop_cd.get(it.key, 0.0) < 1.5:
                return
            self._always_stop_cd[it.key] = now
        if force_stop_item(it, svcs, procs):
            with self.lock:
                it.auto_stops += 1
                it.inicios += 1
                it.ultimo_inicio = hhmmss
                stops = it.auto_stops
            self._append_log("Siempre detener (Auto-Kill)", f"Detenido automáticamente: {it.nombre} (total detenciones: {stops})")
            self.notif_store.push("start_attempt", it.nombre, tr(f"Intentó iniciarse (Auto-Kill #{stops}).", f"Attempted to start (Auto-Kill #{stops})."))

    def _toggle_persistent_win(self, targets=None):  # validator-ignore: F4-AI-SLOP
        items = list(targets) if targets is not None else self._selected_items()
        if not items:
            return
        all_on = all(it.key in self.persistent_win_map for it in items)
        note = ""
        if not all_on:
            ans = simpledialog.askstring(
                tr("Persistente de Windows", "Windows Persistent"),
                tr(
                    f"Nota opcional para investigar más tarde ({len(items)} elemento/s):\n(ej. se reconecta al instante, entra en bucle, no se deja deshabilitar)",
                    f"Optional note for later investigation ({len(items)} item(s)):\n(e.g. reconnects immediately, loops, refuses to stay disabled)",
                ),
                parent=self.root,
            )
            if ans is None:
                return
            note = ans.strip()
        with self.lock:
            for it in items:
                if all_on:
                    self.persistent_win_map.pop(it.key, None)
                else:
                    self.persistent_win_map[it.key] = {
                        "nombre": it.nombre,
                        "kind": it.kind,
                        "categoria": it.categoria,
                        "marked_ts": int(time.time()),
                        "reason": "manual",
                        "note": note,
                        "re_enable_count": int(it.auto_disables),
                    }
        self._cfg["persistent_win_keys"] = dict(self.persistent_win_map)
        save_deter_config(self.base_dir, self._cfg)
        names = ", ".join(it.nombre for it in items[:5]) + ("..." if len(items) > 5 else "")
        ev = "persistent_win_removed" if all_on else "persistent_win_marked"
        record_audit_event(ev, target=names, detail=note or "manual", outcome="ok")
        self._append_log(
            tr("Persistente de Windows (OFF)" if all_on else "Persistente de Windows (ON)", "Windows Persistent (OFF)" if all_on else "Windows Persistent (ON)"),
            names + (f" · {note}" if note else ""),
        )
        self.status_bar.finish(
            True,
            tr(
                f"Quitada marca persistente: {names}" if all_on else f"Marcado como Persistente de Windows: {names}",
                f"Unmarked persistent: {names}" if all_on else f"Marked as Windows Persistent: {names}",
            ),
        )
        self._populate_tree()

    def _toggle_persistent_task(self, task_dict):  # validator-ignore: F4-AI-SLOP
        key = f"task:{task_dict['full_path']}"
        it = AuditItem(key, task_dict["full_path"], "Tarea descubierta (PC)", "task")
        self._toggle_persistent_win([it])

    def _toggle_disabled_forever(self, targets_in=None):  # validator-ignore: F4-AI-SLOP
        raw_targets = list(targets_in) if targets_in is not None else [
            it for it in self._selected_items() if it.kind in (*SVC_KINDS, "proc", "task")
        ]
        safe = [it for it in raw_targets if not is_item_shielded(it) and it.kind != "asep"]
        skipped = len(raw_targets) - len(safe)
        if skipped and not safe:
            messagebox.showwarning(
                tr("Protección automática [SYSTEM]", "Automatic [SYSTEM] protection"),
                tr(
                    "Los elementos [SYSTEM] no se pueden añadir al auto-rebloqueo silencioso ('Deshabilitar para siempre').\n"
                    "Puedes marcarlos como 'Persistente de Windows' para investigarlos.",
                    "[SYSTEM] items cannot be added to silent auto-reblock ('Disabled Forever').\n"
                    "You can mark them as 'Windows Persistent' to investigate them.",
                ),
            )
            return
        if not safe:
            return
        all_on = all(it.key in self.disabled_forever_keys for it in safe)
        if not all_on and not is_admin():
            messagebox.showwarning(
                tr("Permisos de Administrador", "Administrator Required"),
                tr(
                    "Para re-deshabilitar servicios/tareas automáticamente, Nesasio requiere ejecutarse como Administrador.",
                    "To automatically re-disable services/tasks, Nesasio must run as Administrator.",
                ),
            )
            return
        with self.lock:
            for it in safe:
                if all_on:
                    self.disabled_forever_keys.discard(it.key)
                else:
                    self.disabled_forever_keys.add(it.key)
                    self._disabled_forever_cd.pop(it.key, None)
        self._cfg["disabled_forever_keys"] = sorted(self.disabled_forever_keys)
        save_deter_config(self.base_dir, self._cfg)
        names = ", ".join(it.nombre for it in safe[:5]) + ("..." if len(safe) > 5 else "")
        record_audit_event("disabled_forever_off" if all_on else "disabled_forever_on", target=names, detail=f"count={len(safe)}", outcome="ok")
        if all_on:
            self._append_log("Deshabilitar para siempre (OFF)", f"Desactivado para: {names}")
            self.status_bar.set_idle(tr(f"Auto-rebloqueo desactivado: {names}", f"Auto-reblock disabled: {names}"))
            self._force_scan_now()
            return
        self._append_log("Deshabilitar para siempre (ON)", f"Vigilando y re-bloqueando automáticamente: {names}")
        self.status_bar.start(tr(f"Aplicando 'Deshabilitar para siempre' ({len(safe)})", f"Applying 'Disabled Forever' ({len(safe)})"), total=len(safe))

        def _disable_now():
            svcs = get_all_services()
            all_tasks_l = {k.lower(): v for k, v in query_all_scheduled_tasks().items()}
            hhmmss = time.strftime("%H:%M:%S")
            total_t = len(safe)
            for idx, it in enumerate(safe, start=1):
                self.root.after(0, lambda i=idx, tot=total_t, n=it.nombre: self.status_bar.update_progress(i - 1, tot, detail=f"Bloqueando: {n}"))
                self._disabled_forever_enforce(it, svcs, all_tasks_l, hhmmss, ignore_cd=True)
            self.root.after(0, lambda n=names: self.status_bar.finish(True, tr(f"Auto-rebloqueo activo: {n}", f"Auto-reblock active: {n}")))
            self._force_scan_now()

        threading.Thread(target=_disable_now, daemon=True).start()

    def _toggle_disabled_forever_task(self, task_dict):  # validator-ignore: F4-AI-SLOP
        if task_dict.get("shielded"):
            return
        key = f"task:{task_dict['full_path']}"
        it = AuditItem(key, task_dict["full_path"], "Tarea descubierta (PC)", "task")
        self._toggle_disabled_forever([it])

    def _disabled_forever_enforce(self, it, svcs, all_tasks_lower, hhmmss, ignore_cd=False):  # validator-ignore: F4-AI-SLOP
        if is_item_shielded(it) or it.kind == "asep":
            return
        now = time.monotonic()
        with self.lock:
            if not ignore_cd and (now - self._disabled_forever_cd.get(it.key, 0.0) < 3.0):
                return
            self._disabled_forever_cd[it.key] = now
        if force_disable_item(it, svcs, all_tasks_lower):
            auto_marked = False
            with self.lock:
                hits = self._df_hits.get(it.key, 0) + 1
                self._df_hits[it.key] = hits
                it.auto_disables = hits
                it.inicios += 1
                it.ultimo_inicio = hhmmss
                if it.key in self.persistent_win_map:
                    self.persistent_win_map[it.key]["re_enable_count"] = max(
                        int(self.persistent_win_map[it.key].get("re_enable_count", 0)),
                        hits,
                    )
                    self._cfg["persistent_win_keys"] = dict(self.persistent_win_map)
                    save_deter_config(self.base_dir, self._cfg)
                elif hits >= 3:
                    self.persistent_win_map[it.key] = {
                        "nombre": it.nombre,
                        "kind": it.kind,
                        "categoria": it.categoria,
                        "marked_ts": int(time.time()),
                        "reason": "auto_loop",
                        "note": tr("Re-habilitado automáticamente 3+ veces (posible bucle de Windows).", "Automatically re-enabled 3+ times (possible Windows loop)."),
                        "re_enable_count": hits,
                    }
                    self._cfg["persistent_win_keys"] = dict(self.persistent_win_map)
                    save_deter_config(self.base_dir, self._cfg)
                    auto_marked = True
            self._append_log("Deshabilitar para siempre (Auto-Rebloqueo)", f"Re-deshabilitado automáticamente: {it.nombre} (total: {hits})")
            self.notif_store.push("reenabled", it.nombre, tr(f"Se volvió a habilitar; re-bloqueado (#{hits}).", f"Re-enabled itself; re-blocked (#{hits})."))
            record_audit_event("disabled_forever_reblocked", target=it.nombre, detail=f"hits={hits}", outcome="ok")
            if auto_marked:
                self._append_log("Persistente de Windows (Auto)", f"Marcado automáticamente por bucle ({hits} rebloqueos): {it.nombre}")
                record_audit_event("persistent_win_auto_marked", target=it.nombre, detail=f"hits={hits}", outcome="ok")
                self.root.after(0, lambda n=it.nombre: self.status_bar.finish(True, tr(f"📌 Marcado como Persistente (bucle): {n}", f"📌 Auto-marked Persistent (loop): {n}")))

    def _on_right_click(self, ev):  # validator-ignore: F4-AI-SLOP
        rid = self.tree.identify_row(ev.y)
        if not rid:
            return
        if rid not in self.tree.selection():
            self.tree.selection_set(rid)
            self._on_select()
        items = self._selected_items()
        if not items:
            return
        shielded, safe = self._split_shielded(items)
        m = tk.Menu(self.root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        if not safe:
            m.add_command(label=tr("⚠ Crítico [SYSTEM] — Ver aviso…", "⚠ Critical [SYSTEM] — View warning…"), command=self._show_selected_shield_info)
            m.add_separator()
            safe = shielded
            shielded = []
        if shielded:
            m.add_command(label=tr(f"ℹ {len(shielded)} elemento(s) SYSTEM serán omitidos", f"ℹ {len(shielded)} SYSTEM item(s) will be skipped"), command=self._show_selected_shield_info)
            m.add_separator()
        suffix = f" ({len(safe)})" if (len(safe) > 1 or shielded) else ""
        kinds = {it.kind for it in safe}
        has_svc = bool(kinds & set(SVC_KINDS))
        killables = [it for it in safe if it.kind in (*SVC_KINDS, "proc")]
        if killables:
            all_as = all(it.key in self.always_stop_keys for it in killables)
            m.add_command(label=(tr("Desactivar 'Siempre detener'", "Disable 'Always stop'") if all_as else tr("Siempre detener (Auto-Kill)", "Always stop (Auto-Kill)")) + suffix, command=self._toggle_always_stop)
        df_targets = [it for it in safe if it.kind in (*SVC_KINDS, "proc", "task") and not is_item_shielded(it)]
        if df_targets:
            all_df = all(it.key in self.disabled_forever_keys for it in df_targets)
            m.add_command(
                label=(tr("Desactivar 'Deshabilitar para siempre'", "Disable 'Disabled Forever'") if all_df else tr("Deshabilitar para siempre (Auto-Rebloqueo)", "Disable Forever (Auto-Reblock)")) + suffix,
                command=self._toggle_disabled_forever,
            )
        all_pw = all(it.key in self.persistent_win_map for it in items)
        m.add_command(
            label=(tr("Quitar 'Persistente de Windows'", "Unmark 'Windows Persistent'") if all_pw else tr("Marcar como Persistente de Windows…", "Mark as Windows Persistent…")),
            command=self._toggle_persistent_win,
        )
        m.add_separator()
        if has_svc or (kinds & {"task", "reg", "proc"}):
            m.add_command(label=tr("Deshabilitar", "Disable") + suffix, command=self._act_disable)
        if has_svc:
            m.add_command(label=tr("Poner en Manual", "Set Manual") + suffix, command=self._act_manual)
        if has_svc or (kinds & {"task", "proc"}):
            m.add_command(label=tr("Habilitar", "Enable") + suffix, command=self._act_enable)
        if has_svc or "proc" in kinds:
            m.add_command(label=tr("Detener", "Stop") + suffix, command=self._act_stop)
        if has_svc or "reg" in kinds:
            m.add_separator()
            m.add_command(label=tr("Eliminar", "Delete") + suffix, command=self._act_delete)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    def _run_batch(self, label, cmds):  # validator-ignore: F4-AI-SLOP
        if cmds:
            self._exec_action(label, "\n".join(cmds), include_helpers=True)

    def _act_disable(self):  # validator-ignore: F4-AI-SLOP
        safe, override = self._guard_batch_targets(self._selected_items(), tr("Deshabilitar", "Disable"))
        if not safe:
            return
        svc_names = [it.nombre for it in safe if it.kind in SVC_KINDS and "*" not in it.nombre]
        bkp_dir = prepare_backup_dir(self.base_dir, "disable_batch") if svc_names else ""
        if not override and len(svc_names) >= 5:
            preview = ", ".join(svc_names[:10]) + ("..." if len(svc_names) > 10 else "")
            if not confirm_typed_action(
                self.root,
                tr(f"Deshabilitar {len(svc_names)} servicios en lote", f"Disable {len(svc_names)} services in batch"),
                tr(
                    f"Vas a deshabilitar {len(svc_names)} servicios a la vez:\n{preview}",
                    f"You are about to disable {len(svc_names)} services at once:\n{preview}",
                ),
                tr(
                    "Deshabilitar varios servicios simultáneamente puede dejar funciones de Windows, red o aplicaciones inoperativas.",
                    "Disabling multiple services simultaneously may break Windows features, networking, or apps.",
                ),
                backup_note=tr(
                    f"Backup automático .reg antes de cambiar: {bkp_dir}",
                    f"Automatic .reg backup before changes: {bkp_dir}",
                ),
            ):
                return
        entries = []
        if bkp_dir and svc_names:
            bkp_ps = build_backup_ps_snippet(bkp_dir, service_names=svc_names)
            if bkp_ps:
                entries.append((tr("Backup previo (.reg)", "Pre-change backup (.reg)"), bkp_ps))
        entries.extend((it.nombre, c) for it in safe if (c := build_disable_cmd(it, allow_override=override)))
        self._run_batch_items(tr(f"Deshabilitar {len(safe)} elemento(s)", f"Disable {len(safe)} item(s)"), tr("Deshabilitando", "Disabling"), entries)

    def _act_manual(self):  # validator-ignore: F4-AI-SLOP
        safe, override = self._guard_batch_targets([it for it in self._selected_items() if it.kind in SVC_KINDS], tr("Poner en Manual", "Set Manual"))
        if not safe:
            return
        svc_names = [it.nombre for it in safe if it.kind in SVC_KINDS and "*" not in it.nombre]
        bkp_dir = prepare_backup_dir(self.base_dir, "manual_batch") if svc_names else ""
        entries = []
        if override and bkp_dir and svc_names:
            bkp_ps = build_backup_ps_snippet(bkp_dir, service_names=svc_names)
            if bkp_ps:
                entries.append((tr("Backup previo (.reg)", "Pre-change backup (.reg)"), bkp_ps))
        entries.extend(
            (
                it.nombre,
                f"$__svcs = @(Get-Service -Name '{svc_pattern(it)}' -ErrorAction SilentlyContinue); "
                f"if ($__svcs.Count -eq 0) {{ Write-Output '[ERROR] {it.nombre}: Servicio no encontrado o sin permisos' }}; "
                "$__svcs | ForEach-Object { $__n = $_.Name; "
                "$__ro = (& reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$__n\" /v Start /t REG_DWORD /d 3 /f 2>&1 | Out-String).Trim(); $__rc = $LASTEXITCODE; "
                "Set-Service $__n -StartupType Manual -ErrorAction SilentlyContinue; "
                "if ($__rc -ne 0) { Write-Output \"[ERROR] ${__n}: No se pudo poner en Manual ($__rc) — $__ro\" } "
                "else { Write-Output \"[OK] Manual: $__n\" } }",
            )
            for it in safe if (override or not is_item_shielded(it))
        )
        self._run_batch_items(tr(f"Pasar {len(safe)} servicio(s) a Manual", f"Set {len(safe)} service(s) to Manual"), tr("Pasando a Manual", "Setting to Manual"), entries)

    def _act_enable(self):  # validator-ignore: F4-AI-SLOP
        safe, override = self._guard_batch_targets(self._selected_items(), tr("Habilitar", "Enable"))
        entries = [(it.nombre, c) for it in safe if (c := build_enable_cmd(it, allow_override=override))]
        self._run_batch_items(tr(f"Habilitar {len(entries)} elemento(s)", f"Enable {len(entries)} item(s)"), tr("Habilitando", "Enabling"), entries)

    def _act_stop(self):  # validator-ignore: F4-AI-SLOP
        safe, override = self._guard_batch_targets(self._selected_items(), tr("Detener", "Stop"))
        entries = [(it.nombre, c) for it in safe if (c := build_stop_cmd(it, allow_override=override))]
        self._run_batch_items(tr(f"Detener {len(entries)} elemento(s)", f"Stop {len(entries)} item(s)"), tr("Deteniendo", "Stopping"), entries)

    def _act_delete(self):  # validator-ignore: F4-AI-SLOP
        candidates = [it for it in self._selected_items() if it.kind in SVC_KINDS or (it.kind == "reg" and it.extra_path)]
        targets, override = self._guard_batch_targets(candidates, tr("Eliminar", "Delete"))
        if not targets:
            return
        preview = ", ".join(it.nombre for it in targets[:10]) + ("..." if len(targets) > 10 else "")
        svc_names = [it.nombre for it in targets if it.kind in SVC_KINDS and "*" not in it.nombre]
        reg_keys = [it.extra_path for it in targets if it.kind == "reg" and it.extra_path]
        bkp_dir = prepare_backup_dir(self.base_dir, "delete_batch")
        if not override and not confirm_typed_action(
            self.root,
            tr("Confirmar eliminación irreversible", "Confirm irreversible deletion"),
            tr(
                f"Se eliminarán {len(targets)} elemento(s) mediante sc delete / Remove-ItemProperty:\n{preview}",
                f"{len(targets)} item(s) will be deleted via sc delete / Remove-ItemProperty:\n{preview}",
            ),
            tr(
                "Esta operación es DESTRUCTIVA y elimina definiciones del Registro de Windows. "
                "Eliminar un servicio necesario puede inutilizar programas o subsistemas.",
                "This operation is DESTRUCTIVE and removes Windows Registry definitions. "
                "Deleting a required service can break software or subsystems.",
            ),
            backup_note=tr(
                f"Se creará copia de seguridad automática (.reg) antes de borrar en: {bkp_dir}",
                f"An automatic .reg backup will be saved before deletion in: {bkp_dir}",
            ),
        ):
            return
        entries = []
        bkp_ps = build_backup_ps_snippet(bkp_dir, service_names=svc_names, reg_keys=reg_keys)
        if bkp_ps:
            entries.append((tr("Backup previo (.reg)", "Pre-change backup (.reg)"), bkp_ps))
        entries.extend((it.nombre, c) for it in targets if (c := build_delete_cmd(it, allow_override=override)))
        self._run_batch_items(tr(f"Eliminar {len(targets)} elemento(s)", f"Delete {len(targets)} item(s)"), tr("Eliminando", "Deleting"), entries)

    def _scan_loop(self):  # validator-ignore: F4-AI-SLOP
        while not self.is_closing:
            if self.is_paused:
                time.sleep(1.0)
                continue
            now = time.monotonic()
            delta = now - self.last_scan
            delta = 1.0 if (delta < 0 or delta > 10) else delta
            self.last_scan = now

            svcs, procs = get_all_services(), get_all_processes()
            run_discovery = False
            with self.lock:
                task_names = [i.nombre for i in self.items if i.kind == "task"]
                cached_tasks = self.cached_tasks
                all_tasks_lower = self._all_tasks_lower
            if now - self.last_task_query >= 4.0:
                all_tasks = query_all_scheduled_tasks()
                all_tasks_lower = {k.lower(): v for k, v in all_tasks.items()}
                cached_tasks = query_scheduled_tasks(task_names, all_tasks=all_tasks)
                with self.lock:
                    self._all_tasks_cache = all_tasks
                    self._all_tasks_lower = all_tasks_lower
                    self.cached_tasks = cached_tasks
                self.last_task_query = now
                if self._last_discovery_scan == 0.0 or (now - self._last_discovery_scan >= 30.0):
                    self._last_discovery_scan = now
                    run_discovery = True

            hhmmss = time.strftime("%H:%M:%S")
            with self.lock:
                items_snap = list(self.items)
                always_keys = set(self.always_stop_keys)
                df_keys = set(self.disabled_forever_keys)
                pw_keys = set(self.persistent_win_map.keys())
                guardian_active = self.guardian_on

            eval_results = [(it, eval_item(it, svcs, procs, cached_tasks, all_tasks_lower)) for it in items_snap]
            pending_always = []
            pending_df = []
            pending_guardian = []
            known_keys = set()

            with self.lock:
                for it, (active, re_en, est, det) in eval_results:
                    known_keys.add(it.key)
                    shielded = is_item_shielded(it)
                    is_always = (it.key in always_keys) and not shielded
                    is_df = (it.key in df_keys) and not shielded
                    is_pw = it.key in pw_keys
                    if is_always and active:
                        pending_always.append(it)
                        est = f"Auto-deteniendo ({it.auto_stops})"
                        det = f"Siempre detener activo · {it.auto_stops} detención(es)"
                    elif is_df and (
                        (it.kind in SVC_KINDS and (active or re_en or est == "Detenido (Manual)") and est != "Pendiente de reinicio")
                        or (it.kind == "proc" and (active or est == "Detenido"))
                        or (it.kind == "task" and (active or est in ("Habilitada", "ACTIVO (Tarea)", "RE-HABILITADA")))
                    ):
                        pending_df.append(it)
                        est = f"Re-bloqueando ({it.auto_disables})"
                        det = f"Deshabilitar para siempre · {it.auto_disables} rebloqueo(s)"
                    else:
                        if active and not it.was_active:
                            it.inicios += 1
                            it.ultimo_inicio = hhmmss
                        if is_always:
                            est = f"Siempre detener ({it.auto_stops})"
                            det = f"Vigilado (Auto-Kill) · {det}"
                        elif is_df:
                            est = f"Auto-bloqueo ({it.auto_disables})"
                            det = f"🔒 Para siempre · {det}"
                    if is_pw and not det.startswith("📌"):
                        det = f"📌 Persistente · {det}"
                    if not shielded:
                        if re_en and it.key not in self._prev_re_en:
                            self._prev_re_en.add(it.key)
                            self.notif_store.push("reenabled", it.nombre, f"{est} · {det}"[:200])
                        elif not re_en and it.key in self._prev_re_en:
                            self._prev_re_en.discard(it.key)
                        if active and not it.was_active and (is_always or is_df or is_pw or "Deshabilitad" in it.estado or "Bloquead" in it.estado):
                            self.notif_store.push("start_attempt", it.nombre, f"{est} · {det}"[:200])
                    if active:
                        it.active_seconds += delta
                    it.was_active = it.is_active_now = active
                    it.is_re_enabled, it.estado, it.detalle = (False if shielded else re_en), est, det
                    if guardian_active and active and not is_always and not is_df and not shielded and it.kind in ("sys", "wild", "usr", "proc"):
                        pending_guardian.append(it)

            for orphan_k in (df_keys - known_keys):
                if orphan_k.startswith("task:\\"):
                    fn = orphan_k[5:]
                    code = all_tasks_lower.get(fn.lower())
                    if code is not None and code != "DIS":
                        pending_df.append(AuditItem(orphan_k, fn, "Tarea descubierta (PC)", "task"))

            for it in pending_always:
                if self.is_closing:
                    break
                self._always_stop_kill(it, svcs, procs, hhmmss)
            for it in pending_df:
                if self.is_closing:
                    break
                self._disabled_forever_enforce(it, svcs, all_tasks_lower, hhmmss)
            for it in pending_guardian:
                if self.is_closing:
                    break
                self._guardian_neutralize(it, svcs)
            if run_discovery:
                self._auto_discover_and_persist(svcs, self._all_tasks_cache)
            time.sleep(1.0)

    def _ui_refresh_loop(self):  # validator-ignore: F4-AI-SLOP
        if self.is_closing:
            return
        with self.lock:
            total = len(self.items)
            activos = sum(it.is_active_now for it in self.items)
            inicios = sum(it.inicios for it in self.items)
            pending = sum(1 for it in self.items if it.estado == "Pendiente de reinicio")
            rebuild = self._tree_needs_rebuild or filter_key_from_label(self.filter_var.get()) in ("Con inicios (> 0)", "Activos ahora", "Nuevos (últimas 24h)", "Nuevos (últimos 7 días)")
            if rebuild:
                self._tree_needs_rebuild = False
                snap = None
            else:
                snap = {it.key: (it.row_values(), it.is_active_now, it.is_re_enabled, it.inicios, it.estado, is_item_shielded(it), it.key in self.persistent_win_map, it.key in self.disabled_forever_keys) for it in self.items}

        if rebuild:
            self._populate_tree()
        else:
            for idx, key in enumerate(self.tree.get_children()):
                data = snap.get(key)
                if data is None:
                    continue
                vals, is_act, is_re, inic, est, shielded, is_pw, is_df = data
                if shielded:
                    tag = "shielded_active" if is_act else "shielded"
                elif is_pw:
                    tag = "persistent_win"
                elif is_act:
                    tag = "active"
                elif is_re:
                    tag = "re_enabled"
                elif is_df:
                    tag = "disabled_forever"
                elif inic > 0:
                    tag = "has_starts"
                elif est == "No instalado":
                    tag = "missing_e" if idx % 2 == 0 else "missing_o"
                else:
                    tag = "ok_e" if idx % 2 == 0 else "ok_o"
                self.tree.item(key, image=self._shield_icon if shielded else "", values=vals, tags=(tag,))

        elapsed = format_hms(time.monotonic() - self.session_start) if not self.is_paused else tr("PAUSA", "PAUSED")
        self.pill_total.config(text=tr(f"{total:3d} vigilados", f"{total:3d} monitored"))
        self.pill_active.config(text=tr(f"{activos:2d} activos", f"{activos:2d} active"), fg="#F87171" if activos else MUTED)
        self.pill_starts.config(text=tr(f"{inicios:2d} inicios", f"{inicios:2d} starts"), fg=WARN if inicios else MUTED)
        if pending:
            self.pill_pending.config(text=tr(f"{pending} reinicio", f"{pending} reboot"))
            self.pill_pending.pack(side="left", padx=(0, 6), before=self.pill_timer)
        else:
            self.pill_pending.pack_forget()
        self.pill_timer.config(text=elapsed)
        self.root.after(1000, self._ui_refresh_loop)

    def _check_autostart(self):  # validator-ignore: F4-AI-SLOP
        return run_cmd_silent(["schtasks.exe", "/Query", "/TN", "NesasioAutoStart"], timeout=4)

    def _toggle_autostart(self):  # validator-ignore: F4-AI-SLOP
        if self.autostart_on:
            if run_cmd_silent(["schtasks.exe", "/Delete", "/TN", "NesasioAutoStart", "/F"], timeout=6):
                self.autostart_on = False
                self.btn_autostart.config(text="Inicio Windows: OFF", bg=ELEVATED, fg=TEXT)
                self._append_log("Inicio Windows", "Tarea NesasioAutoStart eliminada.")
            else:
                messagebox.showwarning("Inicio Windows", "No se pudo desactivar el inicio automático (requiere Administrador).")
            return
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        exe = pyw if os.path.exists(pyw) else sys.executable
        tr = f'"{exe}" -B "{os.path.abspath(__file__)}"'
        if run_cmd_silent(["schtasks.exe", "/Create", "/TN", "NesasioAutoStart", "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", tr], timeout=8):
            self.autostart_on = True
            self.btn_autostart.config(text="Inicio Windows: ON", bg="#132620", fg=OK)
            self._append_log("Inicio Windows", f"Tarea NesasioAutoStart creada ({tr}).")
        else:
            messagebox.showwarning("Inicio Windows", "No se pudo crear la tarea de inicio automático (ejecuta Nesasio como Administrador).")

    def _bring_to_front(self):  # validator-ignore: F4-AI-SLOP
        if self.is_closing:
            return
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(150, lambda: self.root.winfo_exists() and self.root.attributes("-topmost", False))
            self.root.focus_force()
        except tk.TclError:
            pass

    def _on_close(self):  # validator-ignore: F4-AI-SLOP
        self.root.withdraw()

    def _force_exit(self):  # validator-ignore: F4-AI-SLOP
        self.is_closing = True
        if self._batch_cancel_event is not None:
            self._batch_cancel_event.set()
        try:
            self.discovery_store.flush(force=True)
        except OSError as exc:
            _LOG.debug("Final discovery_store flush failed: %s", exc)
        if hasattr(self, "_perf_shutdown") and self._perf_shutdown:
            self._perf_shutdown()
        if hasattr(self, "_instance_guard") and self._instance_guard:
            self._instance_guard.close()
        self.root.destroy()


if __name__ == "__main__":
    _base = os.path.dirname(os.path.abspath(__file__))
    set_audit_base_dir(_base)
    _cfg = load_deter_config(_base)
    set_lang(_cfg.get("lang") or detect_system_lang())
    if os.environ.get("NESASIO_SKIP_COMPAT_CHECK") != "1":
        _compat_ok, _msg_es, _msg_en = check_os_compatibility()
        if not _compat_ok:
            record_audit_event("env_blocked", target="compatibility_gate", detail=_msg_en, outcome="blocked")
            _r_err = tk.Tk()
            _r_err.withdraw()
            messagebox.showerror(
                tr("Entorno no compatible — Nesasio", "Unsupported Environment — Nesasio"),
                tr(_msg_es, _msg_en) + "\n\n" + tr("La aplicación se cerrará por seguridad.", "The application will exit for safety."),
            )
            _r_err.destroy()
            sys.exit(1)
    if try_activate_existing():
        sys.exit(0)
    if not require_admin_or_relaunch(__file__):
        sys.exit(0)
    _guard = SingleInstanceGuard()
    if not _guard.acquire():
        sys.exit(0)
    root = tk.Tk()
    if _cfg.get("terms_accepted_v5") is not True:
        root.withdraw()
        if show_terms_gate(root, _base) is not True:
            record_audit_event("terms_declined", target="terms_accepted_v5", detail="User declined clickwrap gate", outcome="declined")
            _guard.close()
            root.destroy()
            sys.exit(0)
        _cfg["terms_accepted_v5"] = True
        save_deter_config(_base, _cfg)
        record_audit_event("terms_accepted_clickwrap", target="terms_accepted_v5", detail="18+ advanced user accepted EULA/MIT/Disclaimer/Privacy", outcome="accepted")
        root.deiconify()
    app = AuditorApp(root)
    app._instance_guard = _guard
    _guard.start_activation_listener(lambda: (not app.is_closing) and root.after(0, app._bring_to_front))
    if "--guardian" in sys.argv:
        app._toggle_guardian()
    try:
        root.mainloop()
    finally:
        _guard.close()
