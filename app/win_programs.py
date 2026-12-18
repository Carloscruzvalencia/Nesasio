import json
import logging
import os
import winreg

_LOG = logging.getLogger("nesasio")

_UNINSTALL_ROOTS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
]

_STOP_WORDS = {
    "microsoft", "windows", "update", "setup", "runtime",
    "driver", "client", "edition", "studio",
}

_PROTECTED_DIRS = {
    "microsoft", "windows", "windowsapps", "packages", "temp", "common files",
    "internet explorer", "windows defender", "windows nt", "windows security", "deter",
}

_PROTECTED_REG_KEYS = _PROTECTED_DIRS | {
    "classes", "policies", "clients", "registeredapplications", "wow6432node",
}


def _read_reg_str(key, name):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return str(val).strip() if val is not None else ""
    except OSError:
        return ""


def _read_uninstall_entry(parent_key, subkey_name):
    try:
        with winreg.OpenKey(parent_key, subkey_name) as sk:
            if _read_reg_str(sk, "SystemComponent") == "1" or _read_reg_str(sk, "ParentKeyName"):
                return None
            name = _read_reg_str(sk, "DisplayName")
            uninst = _read_reg_str(sk, "QuietUninstallString") or _read_reg_str(sk, "UninstallString")
            if not name or not uninst:
                return None
            return {
                "name": name,
                "version": _read_reg_str(sk, "DisplayVersion") or "-",
                "publisher": _read_reg_str(sk, "Publisher") or "-",
                "date": _read_reg_str(sk, "InstallDate") or "-",
                "install_loc": _read_reg_str(sk, "InstallLocation"),
                "uninstall": uninst,
            }
    except OSError:
        return None


def _enum_subkeys(key):
    names = []
    idx = 0
    while True:
        try:
            names.append(winreg.EnumKey(key, idx))
            idx += 1
        except OSError:
            break
    return names


def _scan_uninstall_root(hive, sub, seen, out):
    try:
        with winreg.OpenKey(hive, sub) as k:
            for sk_name in _enum_subkeys(k):
                entry = _read_uninstall_entry(k, sk_name)
                if not entry:
                    continue
                dedup = entry["name"].lower()
                if dedup in seen:
                    continue
                seen.add(dedup)
                out.append(entry)
    except OSError as exc:
        _LOG.debug("Uninstall root skipped (%s): %s", sub, exc)


def get_installed_win32_programs():
    """Lee programas Win32/MSI instalados desde las ramas Uninstall del Registro."""
    seen, out = set(), []
    for hive, sub in _UNINSTALL_ROOTS:
        _scan_uninstall_root(hive, sub, seen, out)
    out.sort(key=lambda x: x["name"].lower())
    return out


def _build_leftover_tokens(display_name, publisher):
    tokens = []
    clean = "".join(ch if ch.isalnum() or ch == " " else " " for ch in display_name).strip()
    if len(clean) >= 4:
        tokens.append(clean.lower())
    parts = [p for p in clean.split() if len(p) >= 4 and p.lower() not in _STOP_WORDS]
    if parts:
        tokens.append(parts[0].lower())
    pub_clean = "".join(ch if ch.isalnum() or ch == " " else " " for ch in (publisher or "")).strip().lower()
    if len(pub_clean) >= 5 and pub_clean not in {"microsoft corporation", "microsoft", "unknown"}:
        tokens.append(pub_clean.split()[0])
    return list(dict.fromkeys(tokens))


def _scan_dir_leftovers(search_roots, tokens, found_dirs):
    for root_dir in search_roots:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        try:
            entries = list(os.scandir(root_dir))
        except OSError as exc:
            _LOG.debug("scandir skipped (%s): %s", root_dir, exc)
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            low = entry.name.lower()
            if low in _PROTECTED_DIRS or not any(t in low for t in tokens):
                continue
            norm = os.path.normpath(entry.path)
            if norm not in found_dirs:
                found_dirs.append(norm)


def _scan_reg_hive(hive, hive_lbl, tokens, found_regs):
    try:
        with winreg.OpenKey(hive, "SOFTWARE") as k:
            for sk in _enum_subkeys(k):
                low = sk.lower()
                if low not in _PROTECTED_REG_KEYS and any(t in low for t in tokens):
                    found_regs.append(f"{hive_lbl}\\SOFTWARE\\{sk}")
    except OSError as exc:
        _LOG.debug("Registry leftover scan skipped (%s): %s", hive_lbl, exc)


def _scan_reg_leftovers(tokens):
    found_regs = []
    for hive, hive_lbl in [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]:
        _scan_reg_hive(hive, hive_lbl, tokens, found_regs)
    return found_regs


def scan_program_leftovers(display_name, publisher="", install_loc=""):
    """Busca carpetas y claves de registro huérfanas tras desinstalar un programa Win32."""
    tokens = _build_leftover_tokens(display_name, publisher)
    found_dirs = [os.path.normpath(install_loc)] if (install_loc and os.path.isdir(install_loc)) else []
    search_roots = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""),
        os.environ.get("PROGRAMDATA", r"C:\ProgramData"),
        os.environ.get("PROGRAMFILES", r"C:\Program Files"),
        os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
    ]
    _scan_dir_leftovers(search_roots, tokens, found_dirs)
    found_regs = _scan_reg_leftovers(tokens)
    return found_dirs[:30], found_regs[:20]


def load_deter_config(base_dir):
    path = os.path.join(base_dir, "nesasio_config.json")
    default = {
        "terms_accepted_v1": False,
        "always_stop_keys": [],
        "probalance_on": False,
        "probalance_threshold": 65,
        "cpu_rules": {},
    }
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                default.update(data)
    except (OSError, ValueError) as exc:
        _LOG.debug("load_deter_config failed: %s", exc)
    return default


def save_deter_config(base_dir, cfg):
    path = os.path.join(base_dir, "nesasio_config.json")
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        _LOG.debug("save_deter_config failed: %s", exc)
