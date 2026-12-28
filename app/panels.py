import logging
import os
import threading
import tkinter as tk
from tkinter import ttk

from catalogs import (
    CLOUD_SYNC_SERVICES,
    CRITICAL_NET_SERVICES,
    get_item_impact,
    get_net_sync_status,
)
from i18n import english_privacy_summary, get_lang, localize_eula_section, tr
from win_api import query_ci_events

_LOG = logging.getLogger("nesasio")

# Paleta Windows 11 Mica Dark (Zero AI Slop)
BG = "#0F1115"
SURFACE = "#161920"
ELEVATED = "#1F242D"
BORDER = "#262B36"
TEXT = "#F3F4F6"
MUTED = "#9CA3AF"
DIM = "#6B7280"
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"
OK = "#10B981"
WARN = "#F59E0B"
DANGER = "#DC2626"
ZEBRA_ALT = "#12151B"
SELECT_BG = "#1E293B"

BTN_PALETTES = {
    "neutral": (ELEVATED, TEXT, "#2A303C"),
    "primary": (ACCENT, "#FFFFFF", ACCENT_HOVER),
    "danger": ("#2D1619", "#F87171", "#451A1F"),
    "active_ok": ("#132620", OK, "#1B362D"),
}

PROTECTED_PROCS = {
    "system", "idle", "registry", "smss", "csrss", "wininit", "services",
    "lsass", "svchost", "dwm", "fontdrvhost", "winlogon", "sihost", "msmpeng",
}

REBOOT_TWEAKS = {
    "core_isolation", "hags", "group_svchost", "fast_startup",
    "hibernation", "mouse_accel", "menu_delay_zero", "block_searchhost",
}


def make_btn(parent, text, command, tone="neutral", padx=10, pady=5, font_size=9, state="normal"):
    bg, fg, abg = BTN_PALETTES.get(tone, BTN_PALETTES["neutral"])
    return tk.Button(
        parent, text=text, command=command, state=state,
        bg=bg, fg=fg, activebackground=abg, activeforeground="#FFFFFF",
        relief="flat", bd=0, highlightthickness=0,
        padx=padx, pady=pady,
        font=("Segoe UI", font_size, "bold" if tone == "primary" else "normal"),
        cursor="hand2",
    )


def build_window_icon(base_dir=None):
    """Carga el icono PNG oficial de Nesasio o genera un respaldo vectorial 32x32."""
    if base_dir:
        png = os.path.join(base_dir, "assets", "icon_64.png")
        if os.path.isfile(png):
            try:
                return tk.PhotoImage(file=png)
            except tk.TclError as exc:
                _LOG.debug("icon_64.png load skipped: %s", exc)
    img = tk.PhotoImage(width=32, height=32)
    img.put(BG, to=(0, 0, 32, 32))
    img.put(BORDER, to=(0, 0, 32, 1))
    img.put(BORDER, to=(0, 31, 32, 32))
    img.put(BORDER, to=(0, 0, 1, 32))
    img.put(BORDER, to=(31, 0, 32, 32))
    img.put(ACCENT, to=(7, 6, 12, 26))
    img.put(ACCENT, to=(12, 6, 21, 10))
    img.put(ACCENT, to=(12, 22, 21, 26))
    img.put(ACCENT, to=(21, 9, 25, 23))
    img.put(TEXT, to=(13, 14, 19, 18))
    return img


def apply_window_icon(win, base_dir):
    """Aplica nesasio.ico (barra de tareas) e icon_64.png (diálogos Tkinter)."""
    ico = os.path.join(base_dir, "assets", "nesasio.ico")
    if os.path.isfile(ico):
        try:
            win.iconbitmap(default=ico)
        except tk.TclError as exc:
            _LOG.debug("iconbitmap skipped: %s", exc)
    try:
        img = build_window_icon(base_dir)
        win.iconphoto(True, img)
        win._icon_ref = img
    except tk.TclError as exc:
        _LOG.debug("iconphoto skipped: %s", exc)


class GlobalStatusBar:
    """Barra inferior de estado y progreso en vivo (con modo silencioso si no se monta en un widget)."""

    _SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, parent=None, on_open_log=None):
        self._parent = parent
        self._on_open_log = on_open_log
        self._running = False
        self._spin_idx = 0
        self._start_ts = 0.0
        self._after_id = None
        self._cancel_cb = None
        self._bar_mode = None
        self._frame = None
        if parent is None:
            return

        import time as _time
        self._time = _time

        style = ttk.Style(parent)
        style.configure(
            "Dark.Horizontal.TProgressbar",
            troughcolor=BG,
            background=ACCENT,
            bordercolor=BORDER,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=8,
        )

        self._border = tk.Frame(parent, bg=BORDER, height=1)
        self._border.pack(side="bottom", fill="x")
        self._frame = tk.Frame(parent, bg=SURFACE, padx=12, pady=5)
        self._frame.pack(side="bottom", fill="x")

        left = tk.Frame(self._frame, bg=SURFACE)
        left.pack(side="left", fill="x", expand=True)
        self._lbl_dot = tk.Label(left, text="●", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold"), width=2)
        self._lbl_dot.pack(side="left")
        self._lbl_main = tk.Label(left, text=tr("Listo", "Ready"), bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold"), anchor="w")
        self._lbl_main.pack(side="left", padx=(2, 8))
        self._lbl_detail = tk.Label(left, text="", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), anchor="w")
        self._lbl_detail.pack(side="left", fill="x", expand=True)

        right = tk.Frame(self._frame, bg=SURFACE)
        right.pack(side="right")
        self._prog = ttk.Progressbar(right, orient="horizontal", length=160, mode="determinate", style="Dark.Horizontal.TProgressbar")
        self._lbl_elapsed = tk.Label(right, text="", bg=SURFACE, fg=MUTED, font=("Consolas", 9), width=6, anchor="e")
        self._btn_cancel = make_btn(right, tr("Cancelar", "Cancel"), self._trigger_cancel, "danger", padx=8, pady=2, font_size=8)
        self._btn_log = make_btn(right, tr("Registro", "Log"), self._trigger_log, "neutral", padx=8, pady=2, font_size=8) if on_open_log else None
        if self._btn_log:
            self._btn_log.pack(side="right", padx=(6, 0))

    def _alive(self):
        try:
            return self._frame is not None and bool(self._frame.winfo_exists())
        except tk.TclError:
            return False

    def _trigger_cancel(self):
        cb = self._cancel_cb
        if cb and self._running:
            self._btn_cancel.config(state="disabled", text=tr("Cancelando...", "Cancelling..."))
            self.update_detail(tr("Cancelando operación en curso...", "Cancelling current operation..."))
            cb()

    def _trigger_log(self):
        if self._on_open_log:
            self._on_open_log()

    def _stop_anim(self):
        if self._after_id is not None and self._alive():
            try:
                self._frame.after_cancel(self._after_id)
            except tk.TclError:
                pass
        self._after_id = None
        if self._alive() and self._bar_mode == "indeterminate":
            try:
                self._prog.stop()
            except tk.TclError:
                pass
        self._bar_mode = None

    def _hide_running_widgets(self):
        if not self._alive():
            return
        self._prog.pack_forget()
        self._lbl_elapsed.pack_forget()
        self._btn_cancel.pack_forget()
        self._btn_cancel.config(state="normal", text=tr("Cancelar", "Cancel"))

    def _tick(self):
        if not self._running or not self._alive():
            return
        self._spin_idx = (self._spin_idx + 1) % len(self._SPINNER)
        self._lbl_dot.config(text=self._SPINNER[self._spin_idx], fg=ACCENT)
        elapsed = int(max(0.0, self._time.monotonic() - self._start_ts))
        self._lbl_elapsed.config(text=f"{elapsed // 60:02d}:{elapsed % 60:02d}")
        self._after_id = self._frame.after(150, self._tick)

    def _detail_color(self, text):
        low = text.lower()
        if "[error]" in low or "error:" in low or "cancelad" in low:
            return "#F87171"
        if "esperando" in low or "[aviso]" in low or "solicitando cierre" in low:
            return WARN
        if "[ok]" in low:
            return OK
        return MUTED

    def _clip(self, text, limit=110):
        clean = " ".join(str(text or "").split())
        return (clean[: limit - 1] + "…") if len(clean) > limit else clean

    def set_idle(self, text):
        if not self._alive():
            return
        self._running = False
        self._cancel_cb = None
        self._stop_anim()
        self._hide_running_widgets()
        self._lbl_dot.config(text="●", fg=MUTED)
        self._lbl_main.config(text=self._clip(text, 80), fg=MUTED)
        self._lbl_detail.config(text="", fg=MUTED)

    def start(self, msg, total=None, on_cancel=None):
        if not self._alive():
            return
        self._stop_anim()
        self._running = True
        self._cancel_cb = on_cancel
        self._start_ts = self._time.monotonic()
        self._spin_idx = 0
        self._lbl_dot.config(text=self._SPINNER[0], fg=ACCENT)
        self._lbl_main.config(text=self._clip(msg, 72), fg=TEXT)
        self._lbl_detail.config(text=tr("Iniciando...", "Starting..."), fg=MUTED)
        self._btn_cancel.config(state="normal", text=tr("Cancelar", "Cancel"))

        anchor = self._btn_log
        pack_kw = {"side": "right", "padx": (6, 0)}
        if anchor is not None:
            pack_kw["before"] = anchor

        self._lbl_elapsed.config(text="00:00")
        self._prog.pack_forget()
        self._lbl_elapsed.pack_forget()
        self._btn_cancel.pack_forget()

        if on_cancel is not None:
            self._btn_cancel.pack(**pack_kw)
        self._lbl_elapsed.pack(**pack_kw)
        if total and total > 0:
            self._bar_mode = "determinate"
            self._prog.config(mode="determinate", maximum=total, value=0)
        else:
            self._bar_mode = "indeterminate"
            self._prog.config(mode="indeterminate", maximum=100, value=0)
            self._prog.start(14)
        self._prog.pack(**pack_kw)
        self._after_id = self._frame.after(150, self._tick)

    def update_progress(self, current, total, detail="", title=None):
        if not self._alive():
            return
        if title:
            self._lbl_main.config(text=self._clip(title, 72), fg=TEXT)
        if total and total > 0:
            if self._bar_mode != "determinate":
                try:
                    self._prog.stop()
                except tk.TclError:
                    pass
                self._bar_mode = "determinate"
                self._prog.config(mode="determinate")
            self._prog.config(maximum=total, value=max(0, min(current, total)))
        if detail:
            clipped = self._clip(detail)
            self._lbl_detail.config(text=clipped, fg=self._detail_color(clipped))

    def update_detail(self, line):
        if not self._alive() or not line:
            return
        clipped = self._clip(line)
        self._lbl_detail.config(text=clipped, fg=self._detail_color(clipped))

    def finish(self, ok, msg, detail=""):
        if not self._alive():
            return
        self._running = False
        self._cancel_cb = None
        self._stop_anim()
        self._hide_running_widgets()
        self._lbl_dot.config(text="●", fg=OK if ok else "#F87171")
        self._lbl_main.config(text=self._clip(msg, 88), fg=TEXT if ok else "#F87171")
        if detail:
            clipped = self._clip(detail)
            self._lbl_detail.config(text=clipped, fg=self._detail_color(clipped))
        else:
            self._lbl_detail.config(text="", fg=MUTED)


def make_scrollable(parent):
    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    canvas = tk.Canvas(wrap, bg=BG, highlightthickness=0, bd=0)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview, style="Dark.Vertical.TScrollbar")
    inner = tk.Frame(canvas, bg=BG)
    inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
    cw = canvas.create_window((0, 0), window=inner, anchor="nw")
    canvas.bind("<Configure>", lambda e: canvas.itemconfig(cw, width=e.width))
    canvas.configure(yscrollcommand=vsb.set)
    canvas.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", lambda ev: canvas.yview_scroll(int(-ev.delta / 120), "units")))
    canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))
    return inner


def _load_terms_text(base_dir):
    proj_root = os.path.dirname(base_dir)
    blocks = []
    lang = get_lang()
    for fname in ("LICENSE", "EULA.md", "DISCLAIMER.md", "PRIVACY.md"):
        if fname == "PRIVACY.md" and lang == "en":
            blocks.append(english_privacy_summary())
            continue
        fpath = os.path.join(proj_root, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, encoding="utf-8", errors="ignore") as fh:
                content = fh.read().strip()
                if fname in ("EULA.md", "PRIVACY.md"):
                    content = localize_eula_section(content)
                blocks.append(content)
        except OSError as exc:
            _LOG.debug("Could not read %s: %s", fname, exc)
    if not blocks:
        blocks.append(tr(
            "PELIGRO: ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO. ÚSALA BAJO TU PROPIO RIESGO.\n\n"
            "Nesasio realiza cambios administrativos avanzados en Windows (servicios, Registro, tareas programadas, "
            "Firewall, controladores y procesos). El uso de este software se realiza bajo tu exclusiva responsabilidad.",
            "DANGER: THIS APP CAN DAMAGE AND DISABLE YOUR DEVICE. USE IT AT YOUR OWN RISK.\n\n"
            "Nesasio performs low-level administrative changes on Windows (services, Registry, scheduled tasks, "
            "Firewall, drivers, and processes). You use this software entirely at your own risk.",
        ))
    return ("\n\n" + ("─" * 68) + "\n\n").join(blocks).strip()


def _open_restore_point_ui():
    import subprocess
    try:
        subprocess.Popen(["SystemPropertiesProtection.exe"])
    except OSError as exc:
        _LOG.debug("Could not open SystemPropertiesProtection.exe: %s", exc)


def show_terms_gate(root, base_dir):
    """Aviso legal y relevo de responsabilidad obligatorio de una sola vez antes de abrir la app."""
    accepted = [False]
    win = tk.Toplevel(root)
    win.title(tr(
        "Nesasio — PELIGRO: PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO",
        "Nesasio — DANGER: CAN DAMAGE AND DISABLE YOUR DEVICE",
    ))
    win.configure(bg=BG)
    apply_window_icon(win, base_dir)
    win.update_idletasks()
    w = min(780, max(660, win.winfo_screenwidth() - 80))
    h = min(650, max(530, win.winfo_screenheight() - 90))
    win.geometry(f"{w}x{h}+{max(0, (win.winfo_screenwidth() - w) // 2)}+{max(0, (win.winfo_screenheight() - h) // 2)}")
    win.minsize(640, 510)
    win.attributes("-topmost", True)

    hdr = tk.Frame(win, bg="#1A090B", padx=16, pady=12)
    hdr.pack(fill="x")
    logo_path = os.path.join(base_dir, "assets", "logo_32.png")
    if os.path.isfile(logo_path):
        try:
            win._logo_ref = tk.PhotoImage(file=logo_path)
            tk.Label(hdr, image=win._logo_ref, bg="#1A090B").pack(side="left", padx=(0, 12))
        except tk.TclError as exc:
            _LOG.debug("logo_32.png load skipped: %s", exc)
    hdr_txt = tk.Frame(hdr, bg="#1A090B")
    hdr_txt.pack(side="left")
    tk.Label(
        hdr_txt,
        text=tr(
            "PELIGRO — ESTA APP PUEDE DAÑAR E INHABILITAR TU DISPOSITIVO",
            "DANGER — THIS APP CAN DAMAGE AND DISABLE YOUR DEVICE",
        ),
        bg="#1A090B", fg="#F87171", font=("Segoe UI", 12, "bold"),
    ).pack(anchor="w")
    tk.Label(
        hdr_txt,
        text=tr(
            "ÚSALA BAJO TU PROPIO RIESGO. Si no sabes exactamente qué haces, pulsa «Rechazar y salir».",
            "USE IT AT YOUR OWN RISK. If you are not sure what you are doing, click \"Decline & Exit\".",
        ),
        bg="#1A090B", fg="#FECACA", font=("Segoe UI", 9, "bold"),
    ).pack(anchor="w", pady=(2, 0))
    tk.Frame(win, bg=DANGER, height=2).pack(fill="x")

    warn_box = tk.Frame(win, bg="#360C11", highlightbackground=DANGER, highlightthickness=2, padx=14, pady=10)
    warn_box.pack(fill="x", padx=16, pady=(12, 4))
    tk.Label(
        warn_box,
        text=tr(
            "⛔  ADVERTENCIA CRÍTICA — RIESGO REAL DE DEJAR EL PC INUTILIZABLE",
            "⛔  CRITICAL WARNING — REAL RISK OF RENDERING YOUR PC UNUSABLE",
        ),
        bg="#360C11", fg="#FFFFFF", font=("Segoe UI", 10, "bold"), anchor="w",
    ).pack(fill="x")
    tk.Label(
        warn_box,
        text=tr(
            "Nesasio modifica configuraciones críticas de Windows con privilegios de Administrador y SYSTEM:\n"
            "servicios, Registro, tareas programadas, Firewall, políticas de seguridad/HVCI y archivos.\n"
            "Un uso indebido puede provocar FALLOS GRAVES DE ARRANQUE o dejar el equipo inutilizable:\n"
            "  • Pantallas azules, corrupción de arranque o pérdida de acceso al sistema operativo.\n"
            "  • Degradación o fallo de subsistemas esenciales (seguridad, red, servicios y almacenamiento).\n"
            "  • Pérdida permanente de datos o posible anulación de la garantía del fabricante.\n\n"
            "NO CONTINÚES sin una COPIA DE SEGURIDAD completa en otro disco/nube y un PUNTO DE RESTAURACIÓN.\n"
            "El escudo [SYSTEM] reduce accidentes, pero NO garantiza cero fallos ni sustituye una copia de seguridad.",
            "Nesasio modifies critical Windows settings with Administrator and SYSTEM privileges:\n"
            "services, Registry keys, scheduled tasks, Firewall rules, security/HVCI policies, and files.\n"
            "Misuse can cause CRITICAL BOOT FAILURES or render your device unusable:\n"
            "  • BSODs, boot failures, or complete loss of operating system access.\n"
            "  • Failure of core subsystems (security, networking, services, and storage).\n"
            "  • Permanent data loss or voiding of the manufacturer warranty.\n\n"
            "DO NOT PROCEED without a FULL BACKUP on another drive/cloud and a SYSTEM RESTORE POINT.\n"
            "The [SYSTEM] shield helps prevent accidents, but does NOT guarantee zero risk or replace a backup.",
        ),
        bg="#360C11", fg="#FECACA", font=("Segoe UI", 9), justify="left", anchor="w",
    ).pack(fill="x", pady=(4, 0))

    ack_var = tk.BooleanVar(value=False)

    def _on_toggle():
        on = ack_var.get()
        btn_accept.config(state="normal" if on else "disabled", bg=ACCENT if on else ELEVATED, fg="#FFFFFF" if on else DIM, cursor="hand2" if on else "arrow")

    def _on_accept():
        if ack_var.get():
            accepted[0] = True
            win.destroy()

    def _on_reject(_e=None):
        accepted[0] = False
        if win.winfo_exists():
            win.destroy()

    foot = tk.Frame(win, bg=SURFACE, padx=16, pady=10)
    foot.pack(side="bottom", fill="x")
    tk.Frame(win, bg=BORDER, height=1).pack(side="bottom", fill="x")
    make_btn(foot, tr("Rechazar y salir", "Decline & Exit"), _on_reject, "danger", 14, 6, 9).pack(side="left")
    make_btn(foot, tr("Crear punto de restauración…", "Create Restore Point…"), _open_restore_point_ui, "neutral", 12, 6, 9).pack(side="left", padx=(10, 0))
    btn_accept = make_btn(foot, tr("Aceptar y continuar", "Accept & Continue"), _on_accept, "primary", 16, 6, 9, state="disabled")
    btn_accept.config(bg=ELEVATED, fg=DIM, disabledforeground=DIM, cursor="arrow")
    btn_accept.pack(side="right")

    chk_box = tk.Frame(win, bg=BG, padx=16, pady=8)
    chk_box.pack(side="bottom", fill="x")
    tk.Checkbutton(
        chk_box,
        text=tr(
            "Consentimiento expreso (+18 / usuarios avanzados — clickwrap): declaro ser mayor de 18 años,\n"
            "usuario avanzado o administrador de sistemas, y acepto el EULA, Licencia MIT, Relevo y Privacidad.\n"
            "Entiendo que esta app puede dañar o inhabilitar el dispositivo, anular la garantía del fabricante,\n"
            "y que se guarda un registro local (audit_trail.jsonl) de acciones y confirmaciones. Derechos irrenunciables a salvo.",
            "Explicit consent (18+ / advanced users — clickwrap): I confirm I am 18+ years old, an advanced\n"
            "user or system administrator, and accept the EULA, MIT License, Disclaimer, and Privacy Pledge.\n"
            "I understand misuse can damage/disable my device or void manufacturer warranty, and that a local\n"
            "audit trail (audit_trail.jsonl) records actions and confirmations. Statutory rights remain intact.",
        ),
        variable=ack_var, command=_on_toggle, bg=BG, fg=TEXT, selectcolor=SURFACE,
        activebackground=BG, activeforeground=TEXT, font=("Segoe UI", 9, "bold"), justify="left", anchor="w", cursor="hand2",
    ).pack(fill="x", anchor="w")

    txt_wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    txt_wrap.pack(side="top", fill="both", expand=True, padx=16, pady=(6, 4))
    txt = tk.Text(txt_wrap, bg=SURFACE, fg=TEXT, font=("Consolas", 9), wrap="word", relief="flat", padx=12, pady=10, highlightthickness=0, height=10)
    vsb = tk.Scrollbar(txt_wrap, orient="vertical", command=txt.yview, bg=BORDER, troughcolor=BG, activebackground="#3A4152", relief="flat", bd=0, width=10)
    txt.configure(yscrollcommand=vsb.set)
    txt.insert("1.0", _load_terms_text(base_dir))
    txt.config(state="disabled")
    txt.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    win.protocol("WM_DELETE_WINDOW", _on_reject)
    win.bind("<Escape>", _on_reject)
    win.grab_set()
    win.focus_force()
    win.wait_window()
    return accepted[0]


def show_help_guide(root):
    win = tk.Toplevel(root)
    win.title(tr("Guía rápida — Nesasio", "Quick Guide — Nesasio"))
    win.geometry("640x400")
    win.configure(bg=BG)
    tk.Label(win, text=tr("Guía rápida", "Quick Guide"), bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), pady=12, padx=16).pack(anchor="w")
    guide = tr(
        "1. Qué hace esta aplicación\n"
        "   Vigila servicios, drivers, procesos, tareas y políticas de Windows en tiempo real.\n"
        "   Guarda la fecha de descubrimiento de cada tarea/servicio para detectar cambios recientes.\n\n"
        "2. Código de colores\n"
        "   • Escudo rojo SYSTEM: driver o servicio crítico blindado (visible, solo lectura).\n"
        "   • Gris neutro: detenido o bloqueado correctamente.\n"
        "   • Ámbar: pendiente de reinicio o re-habilitado.\n"
        "   • Rojo: activo ahora o política alterada.\n\n"
        "3. Acciones en lote y catálogo comunitario\n"
        "   Filtra por categoría, 'Activos ahora' o 'Nuevos (últimas 24h)'.\n"
        "   Usa 'Compartir GitHub' para aportar voluntariamente servicios/tareas sanitizados.\n\n"
        "4. Pestañas\n"
        "   • Rendimiento: vista Agrupado/Árbol (PID), Red ETW, Disco E/S, Inspector y DLLs.\n"
        "   • Auditoría: vigilancia y control en vivo de servicios, tareas y políticas.\n"
        "   • Tweaks y Apps: ajustes de sistema, desinstalador y actualizador Winget.",
        "1. What this application does\n"
        "   Monitors Windows services, drivers, processes, scheduled tasks, and policies in real time.\n"
        "   Stores the first-seen date of each task/service to spot recent changes.\n\n"
        "2. Color coding\n"
        "   • Red SYSTEM shield: critical shielded driver or service (visible, read-only).\n"
        "   • Neutral gray: stopped or blocked properly.\n"
        "   • Amber: pending reboot or re-enabled.\n"
        "   • Red: active now or altered policy.\n\n"
        "3. Batch actions & community catalog\n"
        "   Filter by category, 'Active now', or 'New (last 24h)'.\n"
        "   Use 'Share GitHub' to voluntarily contribute sanitized entries.\n\n"
        "4. Tabs\n"
        "   • Performance: Grouped/Tree (PID) view, ETW Network, Disk I/O, Inspector, and DLL finder.\n"
        "   • Audit: live monitoring and control of services, tasks, and policies.\n"
        "   • Tweaks & Apps: system tweaks, uninstaller, and Winget updater.",
    )
    txt = tk.Text(win, bg=SURFACE, fg=TEXT, font=("Segoe UI", 9), relief="flat", wrap="word", padx=14, pady=12)
    txt.pack(fill="both", expand=True, padx=16, pady=(0, 16))
    txt.insert("1.0", guide)
    txt.config(state="disabled")


def open_net_sac_panel(root, callbacks):
    win = tk.Toplevel(root)
    win.title(tr("Red, Steam Cloud y Smart App Control", "Network, Steam Cloud & Smart App Control"))
    win.geometry("760x390")
    win.minsize(680, 350)
    win.configure(bg=BG)

    tk.Label(win, text=tr("Red, Steam Cloud y Seguridad", "Network, Steam Cloud & Security"), bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), padx=16, pady=12).pack(anchor="w")

    c1 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c1.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c1, text=tr("Bloqueo de ejecutables sin firma (Smart App Control / WDAC)", "Unsigned executable blocking (Smart App Control / WDAC)"), bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c1, text=tr("Evita el error 0x11C7 en herramientas portables o juegos sin firma digital.", "Prevents error 0x11C7 on unsigned portable tools or games."), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_ci = tk.Label(c1, text=tr("Comprobando...", "Checking..."), bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_ci.pack(anchor="w", pady=(0, 8))
    r1 = tk.Frame(c1, bg=SURFACE)
    r1.pack(fill="x")
    make_btn(r1, tr("Permitir apps (0)", "Allow apps (0)"), lambda: callbacks["set_ci"](0, refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r1, tr("Solo avisar (2)", "Audit only (2)"), lambda: callbacks["set_ci"](2, refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r1, tr("Bloquear (1)", "Block (1)"), lambda: callbacks["set_ci"](1, refresh), "neutral").pack(side="left", padx=(0, 8))
    btn_force = make_btn(r1, tr("Forzar borrado .cip", "Force delete .cip"), lambda: callbacks["force_cip"](refresh), "danger")
    make_btn(r1, tr("Ver bloqueos (3077)", "View blocks (3077)"), lambda: show_ci_events(root), "neutral").pack(side="right")

    c2 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c2.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c2, text=tr("Internet y guardado en la nube (Steam Cloud / HTTPS)", "Internet & Cloud Sync (Steam Cloud / HTTPS)"), bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c2, text=tr("Gestiona los 8 servicios críticos para conexiones TLS y sincronización de partidas.", "Manages the 8 core services for TLS connections and cloud sync."), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_net = tk.Label(c2, text=tr("Comprobando...", "Checking..."), bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_net.pack(anchor="w", pady=(0, 8))
    r2 = tk.Frame(c2, bg=SURFACE)
    r2.pack(fill="x")
    make_btn(r2, tr("Reparar red y nube", "Repair net & cloud"), lambda: callbacks["enable_cloud"](refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r2, tr("Modo ahorro red", "Minimal net mode"), lambda: callbacks["minimal_net"](refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, tr("Probar HTTPS (443)", "Test HTTPS (443)"), callbacks["test_https"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, tr("Arreglar Steam Cloud", "Fix Steam Cloud"), callbacks["repair_steam"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, tr("Ver 8 servicios", "View 8 services"), lambda: show_net_details(root), "neutral").pack(side="right")

    def refresh():
        if not win.winfo_exists():
            return
        st_ci, cip_txt, cip_active = callbacks["get_ci_text"]()
        lbl_ci.config(text=f"Estado: {st_ci}  {cip_txt}", fg=OK if "Libre" in st_ci else (DANGER if "Estricto" in st_ci else WARN))
        btn_force.pack(side="left", padx=(0, 8)) if (cip_active and "Deshabilitado" in st_ci) else btn_force.pack_forget()
        st_net, net_det, net_fg = callbacks["get_net_text"]()
        lbl_net.config(text=f"Estado: {st_net}  {net_det}", fg=net_fg)

    refresh()


def show_ci_events(root):
    win = tk.Toplevel(root)
    win.title("Eventos de Code Integrity (3077 / 3076)")
    win.geometry("760x440")
    win.configure(bg=BG)
    lbl = tk.Label(win, text="Consultando Microsoft-Windows-CodeIntegrity/Operational...", bg=BG, fg=MUTED, font=("Segoe UI", 9), pady=10, padx=14)
    lbl.pack(anchor="w")
    txt = tk.Text(win, bg=SURFACE, fg=TEXT, font=("Consolas", 9), relief="flat", wrap="word", padx=12, pady=10, state="disabled")
    txt.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def worker():
        events = query_ci_events(10)

        def render():
            if not win.winfo_exists():
                return
            txt.config(state="normal")
            txt.delete("1.0", "end")
            if not events:
                lbl.config(text="Sin eventos recientes (3077 bloqueo / 3076 auditoría).", fg=OK)
                txt.insert("end", "No se encontraron bloqueos recientes.")
            else:
                lbl.config(text=f"{len(events)} eventos detectados (3077 = Bloqueo, 3076 = Auditoría)", fg=WARN)
                for ev in events:
                    eid, t, msg = ev.get("Id", "?"), ev.get("Time", ""), (ev.get("Message") or "").strip()
                    tag = "BLOQUEO (3077)" if eid == 3077 else f"AUDITORÍA ({eid})"
                    txt.insert("end", f"[{t}] {tag}\n{msg}\n{'-' * 72}\n\n")
            txt.config(state="disabled")

        root.after(0, render)

    threading.Thread(target=worker, daemon=True).start()


def show_net_details(root):
    win = tk.Toplevel(root)
    win.title("Servicios de Red y Cloud Sync")
    win.geometry("860x360")
    win.configure(bg=BG)
    tk.Label(win, text="Servicios críticos para HTTPS/TLS, Steam Cloud y carpetas compartidas", bg=BG, fg=TEXT, font=("Segoe UI", 10, "bold"), pady=10, padx=14).pack(anchor="w")

    wrap = tk.Frame(win, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=14, pady=(0, 14))
    tv = ttk.Treeview(wrap, columns=("nombre", "estado", "inicio", "impacto"), show="headings", style="Dark.Treeview")
    for cid, h, w, anc in [("nombre", "Servicio", 155, "w"), ("estado", "Estado", 95, "center"), ("inicio", "Inicio Reg", 110, "center"), ("impacto", "Impacto si se desactiva", 460, "w")]:
        tv.heading(cid, text=h)
        tv.column(cid, width=w, anchor=anc)
    tv.pack(fill="both", expand=True)
    tv.tag_configure("ok", background=BG, foreground=MUTED)
    tv.tag_configure("warn", background=ZEBRA_ALT, foreground=WARN)
    tv.tag_configure("bad", background="#261316", foreground="#F87171")

    _, _, _, details = get_net_sync_status()
    start_names = {2: "Automatic (2)", 3: "Manual (3)", 4: "Disabled (4)"}
    for name in CLOUD_SYNC_SERVICES:
        is_run, reg_start = details.get(name, (False, None))
        tag = "ok" if (is_run and reg_start == 2) else ("bad" if name in CRITICAL_NET_SERVICES else "warn")
        tv.insert("", "end", values=(name, "Running" if is_run else "Stopped", start_names.get(reg_start, str(reg_start or "N/A")), get_item_impact(name, "sys")), tags=(tag,))


def open_cleaner_panel(root, base_dir, status_bar):
    from cleaner_panel import open_cleaner_panel as _open
    return _open(root, base_dir, status_bar)


def build_tweaks_tab(parent, root, base_dir, status_bar, append_log):
    from tweaks_apps_panel import build_tweaks_tab as _build
    return _build(parent, root, base_dir, status_bar, append_log)


def build_apps_tab(parent, root, base_dir, status_bar):
    from tweaks_apps_panel import build_apps_tab as _build
    return _build(parent, root, base_dir, status_bar)


def open_share_catalog_panel(root, base_dir, build_payload_fn, cfg=None, save_cfg_fn=None):
    from share_panel import open_share_catalog_panel as _open
    return _open(root, base_dir, build_payload_fn, cfg, save_cfg_fn)
