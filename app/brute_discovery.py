"""Descubrimiento exhaustivo (fuerza bruta, solo lectura) estilo Sysinternals Autoruns / DFIR.

Cubre:
  1. HKLM\\SYSTEM\\CurrentControlSet\\Services\\* vs SCM (detecta servicios detenidos, drivers y ocultos de SCM).
  2. TaskCache\\Tree\\* + C:\\Windows\\System32\\Tasks vs schtasks (detecta tareas ocultas por SD borrado / Tarrask).
  3. Run / RunOnce / RunOnceEx / Policies\\Explorer\\Run (HKLM y HKCU, 64-bit y WOW6432Node).
  4. Carpetas de Inicio (ProgramData y AppData).
  5. Image File Execution Options (IFEO\\*\\Debugger).
  6. AppInit_DLLs, Winlogon (Userinit/Shell/Notify), BootExecute, LSA Packages (blindados [SYSTEM]).
  7. Suscripciones permanentes WMI (root\\subscription: EventConsumer / EventFilter / Binding).
"""

import json
import logging
import os
import subprocess
import winreg

_LOG = logging.getLogger("nesasio")

_RUN_LOCATIONS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", "HKLM RunOnceEx"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM Policy Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM WOW64 Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM WOW64 RunOnce"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx", "HKCU RunOnceEx"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU Policy Run"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKCU WOW64 Run"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU WOW64 RunOnce"),
]

_DEFAULT_BOOTEXEC = {"autocheck autochk *"}
_DEFAULT_WINLOGON = {
    "userinit": "userinit.exe",
    "shell": "explorer.exe",
}
_DEFAULT_LSA_EMPTY = {"", '""'}


def _reg_prefix(hive):
    return "HKLM:" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU:"


def _read_str_val(key, name):
    try:
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


def scan_registry_services():
    """Enumera TODAS las subclaves de HKLM\\SYSTEM\\CurrentControlSet\\Services con metadatos."""
    found = {}
    base_path = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path, 0, winreg.KEY_READ) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                        svc_type = _read_str_val(sk, "Type")
                        svc_start = _read_str_val(sk, "Start")
                        img = str(_read_str_val(sk, "ImagePath") or "")
                        dname = str(_read_str_val(sk, "DisplayName") or "")
                        if svc_type is None and svc_start is None and not img:
                            continue  # Subclave de parámetros/no es servicio ni driver
                        found[sub.lower()] = {
                            "name": sub,
                            "type": int(svc_type) if isinstance(svc_type, int) else None,
                            "start": int(svc_start) if isinstance(svc_start, int) else None,
                            "image_path": img,
                            "display_name": dname,
                        }
                except OSError as exc:
                    _LOG.debug("Services subkey unreadable (%s): %s", sub, exc)
    except OSError as exc:
        _LOG.debug("Services root open failed: %s", exc)
    return found


def scan_taskcache_tree():
    """Enumera TaskCache\\Tree en el Registro detectando tareas ocultas sin valor SD (técnica Tarrask)."""
    tasks = {}
    tree_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"

    def _walk(rel_path):
        full_reg = tree_root + (("\\" + rel_path) if rel_path else "")
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, full_reg, 0, winreg.KEY_READ) as k:
                tid = _read_str_val(k, "Id")
                sd = _read_str_val(k, "SD")
                if tid is not None:
                    task_path = "\\" + rel_path if rel_path else "\\"
                    tasks[task_path.lower()] = {
                        "path": task_path,
                        "id": str(tid),
                        "missing_sd": sd is None,
                    }
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, idx)
                        idx += 1
                    except OSError:
                        break
                    child = f"{rel_path}\\{sub}" if rel_path else sub
                    _walk(child)
        except OSError:
            return

    _walk("")
    return tasks


def scan_tasks_directory():
    """Escanea físicamente C:\\Windows\\System32\\Tasks en busca de XMLs de tareas programadas."""
    wd = os.environ.get("WINDIR", r"C:\Windows")
    tdir = os.path.join(wd, "System32", "Tasks")
    found = set()
    if not os.path.isdir(tdir):
        return found
    try:
        for root, _, files in os.walk(tdir):
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, tdir)
                found.add("\\" + rel.replace("/", "\\"))
    except OSError as exc:
        _LOG.debug("Tasks directory walk skipped: %s", exc)
    return found


def scan_run_keys():
    """Enumera todas las claves Run / RunOnce / RunOnceEx / Policies (64-bit y WOW6432Node)."""
    entries = []
    for hive, subkey, label in _RUN_LOCATIONS:
        ps_path = f"{_reg_prefix(hive)}\\{subkey}"
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        vname, vdata, _vtype = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    if not vname or not str(vdata or "").strip():
                        continue
                    entries.append({
                        "key": f"reg:{label}:{vname}",
                        "nombre": vname,
                        "categoria": f"Autorun ({label})",
                        "kind": "reg",
                        "extra_path": ps_path,
                        "detail": str(vdata)[:260],
                        "shield_critical": False,
                    })
                # RunOnceEx puede tener subclaves numéricas con comandos
                if subkey.endswith("RunOnceEx"):
                    sidx = 0
                    while True:
                        try:
                            sk_name = winreg.EnumKey(k, sidx)
                            sidx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(k, sk_name, 0, winreg.KEY_READ) as sk:
                                vidx = 0
                                while True:
                                    try:
                                        vn, vd, _vt = winreg.EnumValue(sk, vidx)
                                        vidx += 1
                                    except OSError:
                                        break
                                    if vn and str(vd or "").strip():
                                        entries.append({
                                            "key": f"asep:runonceex:{label}:{sk_name}:{vn}",
                                            "nombre": f"{sk_name}\\{vn}",
                                            "categoria": f"Autorun ({label})",
                                            "kind": "asep",
                                            "extra_path": f"{ps_path}\\{sk_name}",
                                            "detail": str(vd)[:260],
                                            "shield_critical": False,
                                        })
                        except OSError:
                            pass
        except OSError:
            continue
    return entries


def scan_startup_folders():
    """Enumera ejecutables, scripts y accesos directos en las carpetas de Inicio."""
    entries = []
    folders = [
        (os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"), "Inicio (Todos)"),
        (os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"), "Inicio (Usuario)"),
    ]
    for fpath, label in folders:
        if not fpath or not os.path.isdir(fpath):
            continue
        try:
            for fn in sorted(os.listdir(fpath)):
                if fn.lower() == "desktop.ini":
                    continue
                full = os.path.join(fpath, fn)
                if not os.path.isfile(full):
                    continue
                entries.append({
                    "key": f"asep:startup:{label}:{fn}",
                    "nombre": fn,
                    "categoria": f"Persistencia ({label})",
                    "kind": "asep",
                    "extra_path": full,
                    "detail": full,
                    "shield_critical": False,
                })
        except OSError as exc:
            _LOG.debug("Startup folder scan skipped (%s): %s", fpath, exc)
    return entries


def scan_ifeo_and_system_aseps():
    """Escanea IFEO Debuggers, AppInit_DLLs, Winlogon, BootExecute y LSA Packages."""
    entries = []

    # 1. IFEO Debuggers
    ifeo_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_path, 0, winreg.KEY_READ) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                        dbg = _read_str_val(sk, "Debugger")
                        if dbg and str(dbg).strip():
                            entries.append({
                                "key": f"asep:ifeo:{sub}",
                                "nombre": f"IFEO: {sub}",
                                "categoria": "Persistencia / IFEO",
                                "kind": "asep",
                                "extra_path": f"HKLM:\\{ifeo_path}\\{sub}",
                                "detail": f"Debugger -> {dbg}",
                                "shield_critical": False,
                            })
                except OSError:
                    pass
    except OSError:
        pass

    # 2. AppInit_DLLs
    for sub in (
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ) as k:
                dlls = str(_read_str_val(k, "AppInit_DLLs") or "").strip()
                load = _read_str_val(k, "LoadAppInit_DLLs")
                if dlls:
                    tag = "WOW64" if "WOW6432Node" in sub else "x64"
                    entries.append({
                        "key": f"asep:appinit:{tag}",
                        "nombre": f"AppInit_DLLs ({tag})",
                        "categoria": "Persistencia / DLL",
                        "kind": "asep",
                        "extra_path": f"HKLM:\\{sub}",
                        "detail": f"Load={load} · {dlls}",
                        "shield_critical": True,
                    })
        except OSError:
            pass

    # 3. Winlogon Userinit / Shell / Notify (siempre blindado [SYSTEM])
    wl_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, wl_path, 0, winreg.KEY_READ) as k:
            for vname in ("Userinit", "Shell", "GinaDLL"):
                val = str(_read_str_val(k, vname) or "").strip()
                if not val:
                    continue
                low = val.lower().rstrip(",").strip()
                low_v = vname.lower()
                is_std = low_v in _DEFAULT_WINLOGON and low.endswith(_DEFAULT_WINLOGON[low_v]) and "," not in low
                entries.append({
                    "key": f"asep:winlogon:{vname}",
                    "nombre": f"Winlogon\\{vname}",
                    "categoria": "Arranque [SYSTEM]" if is_std else "⚠ Winlogon alterado [SYSTEM]",
                    "kind": "asep",
                    "extra_path": f"HKLM:\\{wl_path}",
                    "detail": val,
                    "shield_critical": True,
                })
    except OSError:
        pass

    # 4. BootExecute (siempre blindado [SYSTEM])
    sm_path = r"SYSTEM\CurrentControlSet\Control\Session Manager"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sm_path, 0, winreg.KEY_READ) as k:
            be = _read_str_val(k, "BootExecute")
            if isinstance(be, list):
                for item in be:
                    s = str(item).strip()
                    if not s:
                        continue
                    is_std = s.lower() in _DEFAULT_BOOTEXEC
                    entries.append({
                        "key": f"asep:bootexec:{s}",
                        "nombre": f"BootExecute: {s}",
                        "categoria": "Arranque [SYSTEM]" if is_std else "⚠ BootExecute extra [SYSTEM]",
                        "kind": "asep",
                        "extra_path": f"HKLM:\\{sm_path}",
                        "detail": s,
                        "shield_critical": True,
                    })
    except OSError:
        pass

    # 5. LSA Security / Notification / Authentication Packages (siempre blindado [SYSTEM])
    lsa_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, lsa_path, 0, winreg.KEY_READ) as k:
            for vname in ("Security Packages", "Notification Packages", "Authentication Packages"):
                vals = _read_str_val(k, vname)
                if not isinstance(vals, list):
                    continue
                cleaned = [str(v).strip() for v in vals if str(v).strip() not in _DEFAULT_LSA_EMPTY]
                if cleaned:
                    entries.append({
                        "key": f"asep:lsa:{vname}",
                        "nombre": f"LSA\\{vname}",
                        "categoria": "Seguridad LSA [SYSTEM]",
                        "kind": "asep",
                        "extra_path": f"HKLM:\\{lsa_path}",
                        "detail": ", ".join(cleaned),
                        "shield_critical": True,
                    })
    except OSError:
        pass

    return entries


def scan_wmi_persistence(timeout=10):
    """Consulta suscripciones permanentes WMI (root\\subscription) vía CIM de solo lectura."""
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference='SilentlyContinue'; "
        "$out = @(); "
        "Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer | ForEach-Object { "
        "  $cmd = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } elseif ($_.ScriptText) { $_.ScriptText } else { $_.PSObject.Properties['ExecutablePath'].Value }; "
        "  $out += [PSCustomObject]@{ Type='Consumer'; Name=[string]$_.Name; Class=[string]$_.CimClass.CimClassName; Detail=[string]$cmd } "
        "}; "
        "Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter | ForEach-Object { "
        "  $out += [PSCustomObject]@{ Type='Filter'; Name=[string]$_.Name; Class='__EventFilter'; Detail=[string]$_.Query } "
        "}; "
        "ConvertTo-Json -InputObject @($out) -Compress"
    )
    entries = []
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = (cp.stdout or "").strip()
        if not raw or raw == "[]":
            return entries
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        for row in parsed:
            nm = str(row.get("Name") or "").strip()
            cls = str(row.get("Class") or "").strip()
            det = str(row.get("Detail") or "").strip()
            if not nm:
                continue
            entries.append({
                "key": f"asep:wmi:{cls}:{nm}",
                "nombre": f"WMI: {nm} ({cls})",
                "categoria": "Persistencia / WMI",
                "kind": "asep",
                "extra_path": r"root\subscription",
                "detail": det[:260],
                "shield_critical": False,
            })
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _LOG.debug("WMI persistence scan skipped: %s", exc)
    return entries


def run_brute_force_sweep(include_wmi=True):
    """Ejecuta el barrido completo de fuerza bruta (solo lectura) y devuelve un dict unificado."""
    reg_svcs = scan_registry_services()
    taskcache = scan_taskcache_tree()
    task_files = scan_tasks_directory()
    aseps = []
    aseps.extend(scan_run_keys())
    aseps.extend(scan_startup_folders())
    aseps.extend(scan_ifeo_and_system_aseps())
    if include_wmi:
        aseps.extend(scan_wmi_persistence())
    return {
        "reg_services": reg_svcs,
        "taskcache": taskcache,
        "task_files": task_files,
        "aseps": aseps,
    }
