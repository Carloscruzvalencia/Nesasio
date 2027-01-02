import ctypes
import locale
import os

_PRIMARY_SPANISH = 0x0A  # LANG_SPANISH in Win32 LANGID
_CURRENT_LANG = None


def _normalize_lang(raw):
    if not raw:
        return ""
    low = str(raw).strip().lower().replace("_", "-")
    if low.startswith("es"):
        return "es"
    if low.startswith("en"):
        return "en"
    return ""


def detect_system_lang():
    """Detecta el idioma del sistema operativo (es / en).

    Prioridad:
      1. Variable de entorno NESASIO_LANG (útil para pruebas o preferencia manual).
      2. Win32 GetUserDefaultUILanguage() (idioma real de la interfaz de Windows).
      3. locale / LANG / LC_ALL.
      4. Respaldo internacional: 'en'.
    """
    env_lang = _normalize_lang(os.environ.get("NESASIO_LANG"))
    if env_lang:
        return env_lang

    if os.name == "nt":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetUserDefaultUILanguage.restype = ctypes.c_ushort
            langid = int(k32.GetUserDefaultUILanguage())
            primary = langid & 0x3FF
            return "es" if primary == _PRIMARY_SPANISH else "en"
        except OSError:
            pass

    for candidate in (
        os.environ.get("LC_ALL"),
        os.environ.get("LANG"),
    ):
        norm = _normalize_lang(candidate)
        if norm:
            return norm

    try:
        loc_name = locale.getlocale()[0]
        norm = _normalize_lang(loc_name)
        if norm:
            return norm
    except (ValueError, TypeError):
        pass

    return "en"


def get_lang():
    global _CURRENT_LANG
    if _CURRENT_LANG is None:
        _CURRENT_LANG = detect_system_lang()
    return _CURRENT_LANG


def set_lang(lang):
    global _CURRENT_LANG
    norm = _normalize_lang(lang)
    _CURRENT_LANG = norm if norm else detect_system_lang()
    return _CURRENT_LANG


def tr(es_text, en_text):
    """Devuelve texto en español o inglés según el idioma activo del sistema."""
    return es_text if get_lang() == "es" else en_text


# Mapeo clave interna de filtro (español, compatible con lógica existente) -> etiqueta visible en inglés
FILTER_EN = {
    "Todos": "All",
    "Blindados [SYSTEM]": "Shielded [SYSTEM]",
    "Persistentes de Windows": "Windows Persistent",
    "Deshabilitar para siempre": "Disabled Forever",
    "Con inicios (> 0)": "With starts (> 0)",
    "Activos ahora": "Active now",
    "Todos los Servicios": "All Services",
    "Nuevos (últimas 24h)": "New (last 24h)",
    "Nuevos (últimos 7 días)": "New (last 7 days)",
    "Detectado activo (PC)": "Detected active (PC)",
    "Detectado en Registro (PC)": "Found in Registry (PC)",
    "Tareas descubiertas (PC)": "Discovered tasks (PC)",
    "Persistencia / Ocultos (ASEP)": "Persistence / Hidden (ASEP)",
    "Solo ocultos / anomalías": "Hidden / anomalies only",
    "Telemetría y Diagnóstico": "Telemetry & Diagnostics",
    "Red y Acceso Remoto": "Network & Remote Access",
    "Xbox, Gaming y Store": "Xbox, Gaming & Store",
    "Hardware, Audio y Sensores": "Hardware, Audio & Sensors",
    "Telefonía, GPS y Módem": "Telephony, GPS & Modem",
    "Nube y Cuenta de Usuario": "Cloud & User Account",
    "Actualizadores y Terceros": "Updaters & Third-Party",
    "Empresa y Dominio": "Enterprise & Domain",
    "Hyper-V (VM)": "Hyper-V (VM)",
    "Sistema y Almacenamiento": "System & Storage",
    "Procesos / Apps": "Processes / Apps",
    "Tareas / Registro": "Tasks / Registry",
}


def filter_label(internal_key):
    if get_lang() == "es":
        return internal_key
    return FILTER_EN.get(internal_key, internal_key)


def filter_key_from_label(label):
    if label in FILTER_EN:
        return label
    for k, v in FILTER_EN.items():
        if v == label:
            return k
    return label


def localize_eula_section(text):
    """Extrae la sección ES o EN de EULA.md si el archivo contiene ambas."""
    if not text:
        return ""
    lang = get_lang()
    if "## Español" in text and "## English" in text:
        head, rest = text.split("## Español", 1)
        es_part, en_part = rest.split("## English", 1)
        if lang == "es":
            return (head.strip() + "\n\n## Español\n" + es_part.strip().rstrip("-").strip()).strip()
        return (head.strip() + "\n\n## English\n" + en_part.strip()).strip()
    return text.strip()


def english_privacy_summary():
    """Resumen en inglés de PRIVACY.md cuando el idioma del sistema no es español."""
    return (
        "# Privacy & Honesty Pledge\n\n"
        "1. **Zero data collection:** Nesasio does NOT collect, remotely store, sell, or share personal data, "
        "host identifiers, IP addresses, process lists, configs, logs, or usage metrics.\n"
        "2. **Zero AI training:** No user data is ever extracted, transmitted, or used to train AI/ML models.\n"
        "3. **100% local & auditable:** Plain-text source code (`.py`, `.ps1`, `.bat`), no obfuscation, "
        "no bundled opaque binaries, and zero external `pip` dependencies. Local configs, `.reg` backups "
        "(`app/backups/`), and traceability log (`app/logs/audit_trail.jsonl`) stay exclusively on your PC. "
        "Live TCP/ETW IPs are read in local memory only and never transmitted.\n"
        "4. **Explicit network connections only:** Outbound requests happen only when you trigger them "
        "(manual HTTPS 443 connectivity test or voluntary sanitized GitHub catalog sharing)."
    )


# Inicializar automáticamente al importar
set_lang(detect_system_lang())
