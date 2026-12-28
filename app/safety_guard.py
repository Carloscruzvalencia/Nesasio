import datetime
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

from i18n import get_lang, tr

APP_VERSION = "2.3.0"
_AUDIT_BASE_DIR = None
_AUDIT_MAX_BYTES = 2 * 1024 * 1024  # 2 MB max before rotating to .1

_LOG = logging.getLogger("nesasio")

# Paleta Mica Dark coherente con panels.py (sin importar panels para evitar ciclos)
_BG = "#0F1115"
_SURFACE = "#161920"
_ELEVATED = "#1F242D"
_BORDER = "#262B36"
_TEXT = "#F3F4F6"
_MUTED = "#9CA3AF"
_DIM = "#6B7280"
_DANGER = "#DC2626"
_WARN = "#F59E0B"
_OK = "#10B981"

_MAX_BACKUPS_KEPT = 30
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\\ ]{1,160}$")
_ALLOWED_REG_ROOTS = (
    "HKLM\\SYSTEM\\",
    "HKLM\\SOFTWARE\\",
    "HKCU\\SOFTWARE\\",
    "HKEY_LOCAL_MACHINE\\SYSTEM\\",
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\",
    "HKEY_CURRENT_USER\\SOFTWARE\\",
)


def check_os_compatibility(os_name=None, win_ver=None, machine=None, py_ver=None):
    """Control estricto de compatibilidad por entorno (bloquea SO/arquitectura/Python no soportados).

    Soporta únicamente Windows 10/11 (64 bits, major >= 10) y Python >= 3.10.
    Devuelve (ok: bool, reason_es: str, reason_en: str).
    """
    eff_os = os_name if os_name is not None else os.name
    eff_machine = str(machine if machine is not None else platform.machine()).lower()
    eff_py = py_ver if py_ver is not None else sys.version_info[:2]

    if tuple(eff_py) < (3, 10):
        return (
            False,
            f"Python {eff_py[0]}.{eff_py[1]} no está soportado. Se requiere Python 3.10 o superior.",
            f"Python {eff_py[0]}.{eff_py[1]} is unsupported. Python 3.10 or newer is required.",
        )

    if eff_os != "nt":
        return (
            False,
            f"Sistema operativo no compatible ({eff_os}). Nesasio solo soporta Windows 10/11 de 64 bits.",
            f"Unsupported operating system ({eff_os}). Nesasio supports 64-bit Windows 10/11 only.",
        )

    if win_ver is None:
        try:
            wv = sys.getwindowsversion()
            eff_wv = (wv.major, wv.minor, wv.build)
        except AttributeError:
            eff_wv = (0, 0, 0)
    else:
        eff_wv = tuple(win_ver)

    if eff_wv[0] < 10 or (len(eff_wv) >= 3 and eff_wv[2] < 10240):
        return (
            False,
            f"Versión de Windows no soportada ({eff_wv[0]}.{eff_wv[1]}.{eff_wv[2] if len(eff_wv) > 2 else 0}). Se requiere Windows 10 (build 10240+) o Windows 11.",
            f"Unsupported Windows version ({eff_wv[0]}.{eff_wv[1]}.{eff_wv[2] if len(eff_wv) > 2 else 0}). Windows 10 (build 10240+) or Windows 11 is required.",
        )

    if eff_machine not in ("amd64", "x86_64", "arm64"):
        return (
            False,
            f"Arquitectura no soportada ({eff_machine}). Nesasio requiere Windows de 64 bits.",
            f"Unsupported architecture ({eff_machine}). Nesasio requires 64-bit Windows.",
        )

    return True, "", ""


def set_audit_base_dir(base_dir):
    """Fija el directorio base para el registro local de trazabilidad (logs/audit_trail.jsonl)."""
    global _AUDIT_BASE_DIR
    _AUDIT_BASE_DIR = base_dir


def get_audit_log_path(base_dir=None):
    target = base_dir or _AUDIT_BASE_DIR
    if not target:
        return ""
    return os.path.join(target, "logs", "audit_trail.jsonl")


def _os_version_string():
    try:
        if os.name == "nt":
            wv = sys.getwindowsversion()
            return f"Windows {wv.major}.{wv.minor}.{wv.build} ({platform.machine()})"
        return platform.platform()
    except Exception:
        return platform.system()


def record_audit_event(event, target="", detail="", outcome="ok", backup_dir="", base_dir=None):
    """Registra un evento crítico en un log local append-only (JSONL) para trazabilidad técnica.

    100% local: nunca se envía fuera del equipo. Incluye fecha/hora, versión de la app,
    versión del SO/Python, acción, confirmación y ruta de respaldo si aplica.
    """
    log_path = get_audit_log_path(base_dir)
    if not log_path:
        return ""
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        if os.path.isfile(log_path) and os.path.getsize(log_path) >= _AUDIT_MAX_BYTES:
            rotated = log_path + ".1"
            if os.path.exists(rotated):
                os.remove(rotated)
            os.replace(log_path, rotated)
        now_local = datetime.datetime.now().astimezone()
        entry = {
            "ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "ts_local": now_local.isoformat(timespec="seconds"),
            "app_version": APP_VERSION,
            "os_version": _os_version_string(),
            "python_version": platform.python_version(),
            "event": str(event),
            "target": str(target)[:240],
            "detail": str(detail)[:400],
            "outcome": str(outcome)[:40],
            "backup_dir": str(backup_dir)[:260],
        }
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return log_path
    except OSError as exc:
        _LOG.debug("Audit trail write failed: %s", exc)
        return ""


def confirmation_keyword():
    """Palabra exacta exigida al usuario para confirmar una acción destructiva."""
    return "CONFIRMAR" if get_lang() == "es" else "CONFIRM"


def validate_confirmation_token(user_input, expected=None):
    """Valida de forma estricta la palabra de confirmación escrita por el usuario."""
    exp = (expected or confirmation_keyword()).strip().upper()
    got = str(user_input or "").strip().upper()
    return bool(exp) and got == exp


def is_safe_service_name(name):
    """Valida un nombre de servicio antes de construir rutas de respaldo o comandos."""
    if not name or not isinstance(name, str):
        return False
    clean = name.strip()
    if "*" in clean or ".." in clean or ";" in clean or "|" in clean or "&" in clean:
        return False
    return bool(_SAFE_NAME_RE.match(clean))


def is_safe_reg_path(path):
    """Permite únicamente rutas de Registro esperadas bajo HKLM/HKCU sin metacaracteres."""
    if not path or not isinstance(path, str):
        return False
    clean = path.strip().replace("/", "\\")
    if any(ch in clean for ch in (";", "|", "&", "`", "$", '"', "'", "\n", "\r")):
        return False
    up = clean.upper()
    return up.startswith(_ALLOWED_REG_ROOTS)


def _sanitize_tag(tag):
    cleaned = re.sub(r"[^A-Za-z0-9_\-]+", "_", str(tag or "accion")).strip("_")
    return cleaned[:48] or "accion"


def _ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def prepare_backup_dir(base_dir, action_tag):
    """Crea una carpeta de copia de seguridad con marca de tiempo y aplica retención."""
    root_bkp = os.path.join(base_dir, "backups")
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    folder = f"{ts}_{_sanitize_tag(action_tag)}"
    target = os.path.join(root_bkp, folder)
    suffix = 1
    while os.path.exists(target):
        target = os.path.join(root_bkp, f"{folder}_{suffix}")
        suffix += 1
    os.makedirs(target, exist_ok=True)
    _prune_old_backups(root_bkp)
    return target


def _prune_old_backups(root_bkp, keep=_MAX_BACKUPS_KEPT):
    try:
        entries = [
            os.path.join(root_bkp, d)
            for d in os.listdir(root_bkp)
            if os.path.isdir(os.path.join(root_bkp, d))
        ]
        entries.sort(key=os.path.getmtime, reverse=True)
        for old_dir in entries[keep:]:
            shutil.rmtree(old_dir, ignore_errors=True)
    except OSError as exc:
        _LOG.debug("Backup pruning skipped: %s", exc)


def create_system_backup(base_dir, action_tag, service_names=None, reg_keys=None):
    """Exporta claves de Registro de servicios/políticas a backups/<ts>_<tag>/ antes de modificarlas.

    Devuelve dict: {ok, backup_dir, exported, failed, manifest_path}.
    No lanza excepciones para no bloquear la UI si una clave no existe o requiere elevación.
    """
    services = [s.strip() for s in (service_names or []) if is_safe_service_name(s)]
    keys = [k.strip().replace("/", "\\") for k in (reg_keys or []) if is_safe_reg_path(k)]
    # Deduplicar conservando orden
    services = list(dict.fromkeys(services))
    keys = list(dict.fromkeys(keys))

    backup_dir = prepare_backup_dir(base_dir, action_tag)
    exported = []
    failed = []
    targets = [(f"svc_{_sanitize_tag(s)}.reg", f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{s}") for s in services]
    targets.extend((f"reg_{idx}_{_sanitize_tag(k.rsplit(chr(92), 1)[-1])}.reg", k) for idx, k in enumerate(keys, start=1))

    for fname, rkey in targets:
        out_path = os.path.join(backup_dir, fname)
        try:
            proc = subprocess.run(
                ["reg.exe", "export", rkey, out_path, "/y"],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode == 0 and os.path.isfile(out_path):
                exported.append({"key": rkey, "file": fname})
            else:
                failed.append({"key": rkey, "code": proc.returncode})
        except (OSError, subprocess.SubprocessError) as exc:
            failed.append({"key": rkey, "error": str(exc)})

    manifest = {
        "created_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "action": str(action_tag),
        "exported": exported,
        "failed": failed,
        "restore_hint": "Double-click any .reg file or run: reg.exe import <file.reg> as Administrator.",
    }
    manifest_path = os.path.join(backup_dir, "manifest.json")
    try:
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        _LOG.debug("Backup manifest write failed: %s", exc)

    record_audit_event(
        "backup_created",
        target=action_tag,
        detail=f"exported={len(exported)} failed={len(failed)}",
        outcome="ok" if (len(exported) > 0 or not targets) else "partial_or_failed",
        backup_dir=backup_dir,
        base_dir=base_dir,
    )
    return {
        "ok": len(exported) > 0 or not targets,
        "backup_dir": backup_dir,
        "exported": exported,
        "failed": failed,
        "manifest_path": manifest_path,
    }


def build_backup_ps_snippet(backup_dir, service_names=None, reg_keys=None):
    """Genera fragmento PowerShell elevado para respaldar claves .reg justo antes de modificarlas."""
    services = list(dict.fromkeys(s.strip() for s in (service_names or []) if is_safe_service_name(s)))
    keys = list(dict.fromkeys(k.strip().replace("/", "\\") for k in (reg_keys or []) if is_safe_reg_path(k)))
    if not backup_dir or (not services and not keys):
        return ""
    lines = [
        f"New-Item -ItemType Directory -Force -Path {_ps_quote(backup_dir)} | Out-Null",
    ]
    for s in services:
        rkey = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{s}"
        out_f = os.path.join(backup_dir, f"svc_{_sanitize_tag(s)}.reg")
        lines.append(
            f"& reg.exe export {_ps_quote(rkey)} {_ps_quote(out_f)} /y 2>$null | Out-Null"
        )
    for idx, k in enumerate(keys, start=1):
        leaf = _sanitize_tag(k.rsplit("\\", 1)[-1])
        out_f = os.path.join(backup_dir, f"reg_{idx}_{leaf}.reg")
        lines.append(
            f"& reg.exe export {_ps_quote(k)} {_ps_quote(out_f)} /y 2>$null | Out-Null"
        )
    lines.append(f'Write-Output "[OK] Backup local guardado en: {backup_dir}"')
    return "\n".join(lines)


def _open_restore_point():
    try:
        subprocess.Popen(["SystemPropertiesProtection.exe"])
    except OSError as exc:
        _LOG.debug("SystemPropertiesProtection.exe launch skipped: %s", exc)


def confirm_typed_action(
    parent,
    title,
    summary,
    consequences,
    keyword=None,
    backup_note="",
):
    """Diálogo de confirmación explícita (seguridad por diseño): exige escribir CONFIRMAR / CONFIRM.

    Devuelve True únicamente si el usuario escribe la palabra exacta y pulsa confirmar.
    """
    exp = (keyword or confirmation_keyword()).strip().upper()
    result = [False]

    win = tk.Toplevel(parent)
    win.title(title)
    win.configure(bg=_BG)
    win.resizable(False, False)
    win.transient(parent)

    hdr = tk.Frame(win, bg="#1F0D10", padx=16, pady=12)
    hdr.pack(fill="x")
    tk.Label(
        hdr,
        text=tr("CONFIRMACIÓN REQUERIDA — ACCIÓN CRÍTICA", "CONFIRMATION REQUIRED — CRITICAL ACTION"),
        bg="#1F0D10",
        fg="#F87171",
        font=("Segoe UI", 10, "bold"),
        anchor="w",
    ).pack(fill="x")
    tk.Frame(win, bg=_DANGER, height=2).pack(fill="x")

    body = tk.Frame(win, bg=_BG, padx=16, pady=12)
    body.pack(fill="both", expand=True)

    tk.Label(
        body,
        text=summary,
        bg=_BG,
        fg=_TEXT,
        font=("Segoe UI", 9, "bold"),
        justify="left",
        anchor="w",
        wraplength=520,
    ).pack(fill="x")

    warn_box = tk.Frame(body, bg="#2A1215", highlightbackground=_DANGER, highlightthickness=1, padx=12, pady=8)
    warn_box.pack(fill="x", pady=(10, 8))
    tk.Label(
        warn_box,
        text=consequences,
        bg="#2A1215",
        fg="#FECACA",
        font=("Segoe UI", 9),
        justify="left",
        anchor="w",
        wraplength=496,
    ).pack(fill="x")

    if backup_note:
        tk.Label(
            body,
            text=backup_note,
            bg=_BG,
            fg=_OK,
            font=("Segoe UI", 8, "bold"),
            justify="left",
            anchor="w",
            wraplength=520,
        ).pack(fill="x", pady=(0, 8))

    tk.Label(
        body,
        text=tr(
            f"Para continuar, escribe exactamente «{exp}» en el recuadro:",
            f"To continue, type exactly \"{exp}\" in the box below:",
        ),
        bg=_BG,
        fg=_MUTED,
        font=("Segoe UI", 9),
        anchor="w",
    ).pack(fill="x", pady=(4, 4))

    entry_var = tk.StringVar()
    ent = tk.Entry(
        body,
        textvariable=entry_var,
        bg=_SURFACE,
        fg=_TEXT,
        insertbackground=_TEXT,
        relief="flat",
        font=("Consolas", 11, "bold"),
        highlightbackground=_BORDER,
        highlightcolor=_DANGER,
        highlightthickness=1,
    )
    ent.pack(fill="x", ipady=5)

    foot = tk.Frame(win, bg=_SURFACE, padx=16, pady=10)
    foot.pack(fill="x")
    tk.Frame(win, bg=_BORDER, height=1).pack(side="bottom", fill="x")

    def _cancel(_e=None):
        result[0] = False
        if win.winfo_exists():
            win.destroy()

    def _confirm(_e=None):
        if validate_confirmation_token(entry_var.get(), exp):
            result[0] = True
            win.destroy()

    btn_cancel = tk.Button(
        foot,
        text=tr("Cancelar", "Cancel"),
        command=_cancel,
        bg=_ELEVATED,
        fg=_TEXT,
        activebackground="#2A303C",
        activeforeground="#FFFFFF",
        relief="flat",
        bd=0,
        padx=14,
        pady=5,
        font=("Segoe UI", 9),
        cursor="hand2",
    )
    btn_cancel.pack(side="left")

    btn_rp = tk.Button(
        foot,
        text=tr("Punto de restauración…", "Restore Point…"),
        command=_open_restore_point,
        bg=_ELEVATED,
        fg=_MUTED,
        activebackground="#2A303C",
        activeforeground="#FFFFFF",
        relief="flat",
        bd=0,
        padx=10,
        pady=5,
        font=("Segoe UI", 8),
        cursor="hand2",
    )
    btn_rp.pack(side="left", padx=(8, 0))

    btn_ok = tk.Button(
        foot,
        text=tr("Ejecutar acción", "Execute action"),
        command=_confirm,
        state="disabled",
        bg=_ELEVATED,
        fg=_DIM,
        disabledforeground=_DIM,
        activebackground="#B91C1C",
        activeforeground="#FFFFFF",
        relief="flat",
        bd=0,
        padx=14,
        pady=5,
        font=("Segoe UI", 9, "bold"),
        cursor="arrow",
    )
    btn_ok.pack(side="right")

    def _on_type(*_a):
        matched = validate_confirmation_token(entry_var.get(), exp)
        btn_ok.config(
            state="normal" if matched else "disabled",
            bg=_DANGER if matched else _ELEVATED,
            fg="#FFFFFF" if matched else _DIM,
            cursor="hand2" if matched else "arrow",
        )
        ent.config(highlightcolor=_OK if matched else _DANGER)

    entry_var.trace_add("write", _on_type)
    ent.bind("<Return>", _confirm)
    win.bind("<Escape>", _cancel)
    win.protocol("WM_DELETE_WINDOW", _cancel)

    win.update_idletasks()
    w = max(560, win.winfo_reqwidth())
    h = win.winfo_reqheight()
    px = parent.winfo_rootx() + max(0, (parent.winfo_width() - w) // 2)
    py = parent.winfo_rooty() + max(0, (parent.winfo_height() - h) // 2)
    win.geometry(f"{w}x{h}+{px}+{py}")

    ent.focus_set()
    win.grab_set()
    win.wait_window()
    record_audit_event(
        "typed_confirm_accepted" if result[0] else "typed_confirm_cancelled",
        target=title,
        detail=summary,
        outcome="confirmed" if result[0] else "cancelled",
        backup_dir=backup_note,
    )
    return result[0]
