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
        self._lbl_main = tk.Label(left, text="Listo", bg=SURFACE, fg=TEXT, font=("Segoe UI", 9, "bold"), anchor="w")
        self._lbl_main.pack(side="left", padx=(2, 8))
        self._lbl_detail = tk.Label(left, text="", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), anchor="w")
        self._lbl_detail.pack(side="left", fill="x", expand=True)

        right = tk.Frame(self._frame, bg=SURFACE)
        right.pack(side="right")
        self._prog = ttk.Progressbar(right, orient="horizontal", length=160, mode="determinate", style="Dark.Horizontal.TProgressbar")
        self._lbl_elapsed = tk.Label(right, text="", bg=SURFACE, fg=MUTED, font=("Consolas", 9), width=6, anchor="e")
        self._btn_cancel = make_btn(right, "Cancelar", self._trigger_cancel, "danger", padx=8, pady=2, font_size=8)
        self._btn_log = make_btn(right, "Registro", self._trigger_log, "neutral", padx=8, pady=2, font_size=8) if on_open_log else None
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
            self._btn_cancel.config(state="disabled", text="Cancelando...")
            self.update_detail("Cancelando operación en curso...")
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
        self._btn_cancel.config(state="normal", text="Cancelar")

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
        self._lbl_detail.config(text="Iniciando...", fg=MUTED)
        self._btn_cancel.config(state="normal", text="Cancelar")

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
    for fname in ("LICENSE", "DISCLAIMER.md", "PRIVACY.md"):
        fpath = os.path.join(proj_root, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, encoding="utf-8", errors="ignore") as fh:
                blocks.append(fh.read().strip())
        except OSError as exc:
            _LOG.debug("Could not read %s: %s", fname, exc)
    if not blocks:
        blocks.append(
            "RELEVO EXPRESO DE RESPONSABILIDAD (MIT LICENSE)\n\n"
            "Nesasio realiza cambios administrativos avanzados en Windows (servicios, Registro, tareas programadas, "
            "Firewall, drivers y procesos). El uso de este software se realiza bajo tu exclusiva responsabilidad.\n\n"
            "PRIVACIDAD Y HONESTIDAD:\n"
            "Esta aplicación es 100 % local, no recopila datos personales, no incluye telemetría ni rastreadores."
        )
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
    win.title("Nesasio — ADVERTENCIA CRÍTICA, Copia de Seguridad y Aviso Legal")
    win.configure(bg=BG)
    apply_window_icon(win, base_dir)
    win.update_idletasks()
    w = min(780, max(660, win.winfo_screenwidth() - 80))
    h = min(640, max(520, win.winfo_screenheight() - 90))
    win.geometry(f"{w}x{h}+{max(0, (win.winfo_screenwidth() - w) // 2)}+{max(0, (win.winfo_screenheight() - h) // 2)}")
    win.minsize(640, 500)
    win.attributes("-topmost", True)

    hdr = tk.Frame(win, bg=SURFACE, padx=16, pady=12)
    hdr.pack(fill="x")
    logo_path = os.path.join(base_dir, "assets", "logo_32.png")
    if os.path.isfile(logo_path):
        try:
            win._logo_ref = tk.PhotoImage(file=logo_path)
            tk.Label(hdr, image=win._logo_ref, bg=SURFACE).pack(side="left", padx=(0, 12))
        except tk.TclError as exc:
            _LOG.debug("logo_32.png load skipped: %s", exc)
    hdr_txt = tk.Frame(hdr, bg=SURFACE)
    hdr_txt.pack(side="left")
    tk.Label(hdr_txt, text="Nesasio — ADVERTENCIA DE RIESGO, Copia de Seguridad y Aviso Legal", bg=SURFACE, fg=TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
    tk.Label(hdr_txt, text="Lee atentamente los riesgos antes de continuar. Debes aceptar estas condiciones para usar Nesasio.", bg=SURFACE, fg="#FCA5A5", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(2, 0))
    tk.Frame(win, bg=BORDER, height=1).pack(fill="x")

    warn_box = tk.Frame(win, bg="#2C1216", highlightbackground=DANGER, highlightthickness=1, padx=14, pady=10)
    warn_box.pack(fill="x", padx=16, pady=(12, 4))
    tk.Label(
        warn_box,
        text="⚠  AVISO IMPORTANTE — RIESGO REAL DE DAÑOS GRAVES EN WINDOWS",
        bg="#2C1216", fg="#FCA5A5", font=("Segoe UI", 10, "bold"), anchor="w",
    ).pack(fill="x")
    tk.Label(
        warn_box,
        text=(
            "Modificar servicios, controladores, Registro, tareas programadas o Firewall puede causar daños graves:\n"
            "  • Pantallazos azules o imposibilidad de arrancar Windows (ej. INACCESSIBLE_BOOT_DEVICE 0x7B).\n"
            "  • Rotura de Microsoft Store, Xbox/Game Pass, Windows Terminal (wt.exe) o la terminal de VS Code /\n"
            "    Antigravity si usa pwsh.exe de la Store (error 0xC0EA0001 / 3236560897).\n"
            "  • Pérdida de red, audio, impresoras, drivers, datos o inestabilidad general del sistema.\n\n"
            "RECOMENDACIÓN OBLIGATORIA: haz una COPIA DE SEGURIDAD completa de tus archivos importantes y crea\n"
            "un PUNTO DE RESTAURACIÓN de Windows antes de aplicar cualquier cambio. Aunque Nesasio incluye el\n"
            "escudo [SYSTEM] para blindar drivers y servicios críticos, no sustituye una copia de seguridad."
        ),
        bg="#2C1216", fg="#FECACA", font=("Segoe UI", 9), justify="left", anchor="w",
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
    make_btn(foot, "Rechazar y salir", _on_reject, "danger", 14, 6, 9).pack(side="left")
    make_btn(foot, "Crear punto de restauración…", _open_restore_point_ui, "neutral", 12, 6, 9).pack(side="left", padx=(10, 0))
    btn_accept = make_btn(foot, "Aceptar y continuar", _on_accept, "primary", 16, 6, 9, state="disabled")
    btn_accept.config(bg=ELEVATED, fg=DIM, disabledforeground=DIM, cursor="arrow")
    btn_accept.pack(side="right")

    chk_box = tk.Frame(win, bg=BG, padx=16, pady=8)
    chk_box.pack(side="bottom", fill="x")
    tk.Checkbutton(
        chk_box,
        text=(
            "Entiendo que modificar Windows puede causar fallos graves (incluso pérdida de arranque o rotura de apps/terminales).\n"
            "Sé que se recomienda hacer una copia de seguridad y un punto de restauración antes de aplicar cambios,\n"
            "y acepto la Licencia, el Relevo de Responsabilidad y la Política de Privacidad bajo mi exclusiva responsabilidad."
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
    win.title("Guía rápida — Nesasio")
    win.geometry("640x400")
    win.configure(bg=BG)
    tk.Label(win, text="Guía rápida", bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), pady=12, padx=16).pack(anchor="w")
    guide = (
        "1. Qué hace esta aplicación\n"
        "   Vigila servicios, procesos, tareas y políticas de Windows en tiempo real.\n"
        "   Guarda la fecha de descubrimiento de cada tarea/servicio para detectar cambios recientes.\n\n"
        "2. Código de colores\n"
        "   • Gris neutro: detenido o bloqueado correctamente.\n"
        "   • Ámbar: pendiente de reinicio o re-habilitado.\n"
        "   • Rojo: activo ahora o política alterada.\n\n"
        "3. Acciones en lote y catálogo comunitario\n"
        "   Filtra por categoría, 'Activos ahora' o 'Nuevos (últimas 24h)'.\n"
        "   Usa 'Compartir GitHub' para aportar voluntariamente servicios/tareas sanitizados.\n\n"
        "4. Pestañas\n"
        "   • Rendimiento: Red TCP/UDP, Disco E/S, Handles, CPU, GPU y RAM.\n"
        "   • Auditoría: vigilancia y control en vivo de servicios, tareas y políticas.\n"
        "   • Tweaks y Apps: ajustes de sistema, desinstalador y actualizador Winget."
    )
    txt = tk.Text(win, bg=SURFACE, fg=TEXT, font=("Segoe UI", 9), relief="flat", wrap="word", padx=14, pady=12)
    txt.pack(fill="both", expand=True, padx=16, pady=(0, 16))
    txt.insert("1.0", guide)
    txt.config(state="disabled")


def open_net_sac_panel(root, callbacks):
    win = tk.Toplevel(root)
    win.title("Red, Steam Cloud y Smart App Control")
    win.geometry("760x390")
    win.minsize(680, 350)
    win.configure(bg=BG)

    tk.Label(win, text="Red, Steam Cloud y Seguridad", bg=BG, fg=TEXT, font=("Segoe UI", 13, "bold"), padx=16, pady=12).pack(anchor="w")

    c1 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c1.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c1, text="Bloqueo de ejecutables sin firma (Smart App Control / WDAC)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c1, text="Evita el error 0x11C7 en herramientas portables o juegos sin firma digital.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_ci = tk.Label(c1, text="Comprobando...", bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_ci.pack(anchor="w", pady=(0, 8))
    r1 = tk.Frame(c1, bg=SURFACE)
    r1.pack(fill="x")
    make_btn(r1, "Permitir apps (0)", lambda: callbacks["set_ci"](0, refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r1, "Solo avisar (2)", lambda: callbacks["set_ci"](2, refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r1, "Bloquear (1)", lambda: callbacks["set_ci"](1, refresh), "neutral").pack(side="left", padx=(0, 8))
    btn_force = make_btn(r1, "Forzar borrado .cip", lambda: callbacks["force_cip"](refresh), "danger")
    make_btn(r1, "Ver bloqueos (3077)", lambda: show_ci_events(root), "neutral").pack(side="right")

    c2 = tk.Frame(win, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
    c2.pack(fill="x", padx=16, pady=(0, 12))
    tk.Label(c2, text="Internet y guardado en la nube (Steam Cloud / HTTPS)", bg=SURFACE, fg=TEXT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
    tk.Label(c2, text="Gestiona los 8 servicios críticos para conexiones TLS y sincronización de partidas.", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
    lbl_net = tk.Label(c2, text="Comprobando...", bg=SURFACE, fg=TEXT, font=("Consolas", 9))
    lbl_net.pack(anchor="w", pady=(0, 8))
    r2 = tk.Frame(c2, bg=SURFACE)
    r2.pack(fill="x")
    make_btn(r2, "Reparar red y nube", lambda: callbacks["enable_cloud"](refresh), "primary").pack(side="left", padx=(0, 8))
    make_btn(r2, "Modo ahorro red", lambda: callbacks["minimal_net"](refresh), "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Probar HTTPS (443)", callbacks["test_https"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Arreglar Steam Cloud", callbacks["repair_steam"], "neutral").pack(side="left", padx=(0, 8))
    make_btn(r2, "Ver 8 servicios", lambda: show_net_details(root), "neutral").pack(side="right")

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
