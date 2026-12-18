import os
import re
import time

from catalogs import CORE_WINDOWS_SERVICES, get_item_impact, get_service_category
from discovery_store import format_discovery_age
from win_api import (
    SERVICE_RUNNING,
    SERVICE_START_PENDING,
    format_hms,
    read_reg_dword,
    read_reg_value,
    read_service_start,
    run_cmd_silent,
    terminate_pid,
)

SVC_KINDS = ("sys", "wild", "man", "usr")


class AuditItem:
    __slots__ = (
        "active_seconds",
        "auto_stops",
        "categoria",
        "descubierto",
        "detalle",
        "estado",
        "expected_dword",
        "extra_path",
        "first_seen_ts",
        "impacto",
        "inicios",
        "is_active_now",
        "is_re_enabled",
        "key",
        "kind",
        "nombre",
        "ultimo_inicio",
        "was_active",
    )

    def __init__(self, key, nombre, categoria, kind, extra_path=None, expected_dword=0):
        self.key = key
        self.nombre = nombre
        self.categoria = categoria
        self.kind = kind
        self.extra_path = extra_path
        self.expected_dword = expected_dword
        self.estado = "Pendiente"
        self.detalle = ""
        self.descubierto = "-"
        self.first_seen_ts = 0.0
        self.impacto = get_item_impact(nombre, kind)
        self.inicios = 0
        self.auto_stops = 0
        self.active_seconds = 0.0
        self.ultimo_inicio = "-"
        self.is_active_now = False
        self.is_re_enabled = False
        self.was_active = False

    def reset(self):
        self.inicios = 0
        self.auto_stops = 0
        self.active_seconds = 0.0
        self.ultimo_inicio = "-"
        self.is_active_now = False
        self.is_re_enabled = False
        self.was_active = False

    def row_values(self):
        return (
            self.nombre, self.categoria, self.estado, self.inicios,
            format_hms(self.active_seconds), self.descubierto, self.impacto, self.detalle,
        )


def load_items_from_script(base_dir):
    ps_path = os.path.join(base_dir, "optimize_system.ps1")
    content = ""
    if os.path.exists(ps_path):
        with open(ps_path, encoding="utf-8", errors="replace") as f:
            content = f.read()

    def arr(var):
        m = re.search(rf"\${re.escape(var)}\s*=\s*@\(([\s\S]*?)\)", content, re.MULTILINE)
        return re.findall(r'"([^"]+)"', m.group(1)) if m else []

    items, seen = [], set()
    script_svcs, script_tasks = set(), set()

    def add(name, cat, kind, path=None, val=0):
        key = f"{kind}:{name}"
        if key.lower() not in seen:
            seen.add(key.lower())
            items.append(AuditItem(key, name, cat, kind, path, val))

    for s in (arr("serviciosSistema") or ["DiagTrack", "DPS", "DoSvc", "MapsBroker", "SysMain", "WbioSrvc", "WerSvc"]) + arr("serviciosEliminar"):
        script_svcs.add(s)
        add(s, get_service_category(s), "sys", val=4)
    for s in arr("serviciosSistemaWildcard"):
        script_svcs.add(s)
        add(s, get_service_category(s), "wild", val=4)
    for s in arr("serviciosManual"):
        script_svcs.add(s)
        add(s, get_service_category(s), "man", val=3)
    for s in arr("serviciosUsuario"):
        script_svcs.add(s)
        add(s, get_service_category(s), "usr", val=4)
    for p in arr("widgetProcesos") + ["StoreExperienceHost", "SoftLandingTask", "SearchIndexer", "WinRAR", "CrossDeviceResume"]:
        add(p, "Proceso / App", "proc")
    for tp in arr("rutasTareas"):
        script_tasks.add(tp)
        add(tp, "Tarea Programada", "task")
    pol = re.search(r"\$politicas\s*=\s*@\(([\s\S]*?)\n\)", content, re.MULTILINE)
    if pol:
        for m in re.finditer(r'Path\s*=\s*"([^"]+)"\s*;\s*Name\s*=\s*"([^"]+)"\s*;\s*Value\s*=\s*(\d+)', pol.group(1)):
            add(m.group(2), "Politica Registro", "reg", m.group(1), int(m.group(3)))
    return items, script_svcs, script_tasks


def svc_pattern(it):
    return (f"{it.nombre}*" if it.kind == "usr" else it.nombre).replace("'", "''")


def build_disable_cmd(it):
    if it.kind in SVC_KINDS:
        pat, tpl = svc_pattern(it), it.nombre.replace("'", "''")
        ps = (
            f"Get-Service -Name '{pat}' -ErrorAction SilentlyContinue | ForEach-Object {{ "
            "Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Set-Service $_.Name -StartupType Disabled -ErrorAction SilentlyContinue; "
            "sc.exe config $_.Name start= disabled | Out-Null; sc.exe failure $_.Name reset= 0 actions= \"\" | Out-Null; "
            "$r = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $_.Name; "
            "if (Test-Path $r) { Set-ItemProperty $r -Name Start -Value 4 -Type DWord -Force -ErrorAction SilentlyContinue; "
            "Set-ItemProperty $r -Name DelayedAutostart -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue; "
            "Remove-Item ($r + '\\TriggerInfo') -Recurse -Force -ErrorAction SilentlyContinue }; "
            "Write-Output \"[OK] Deshabilitado servicio: $($_.Name)\" }"
        )
        if it.kind == "usr":
            ps += f"; reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{tpl}' /v Start /t REG_DWORD /d 4 /f | Out-Null"
        return ps
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        exe_esc = exe.replace("'", "''")
        extra = ""
        if it.nombre.lower() == "crossdeviceresume":
            extra = (
                "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsResumeAllowed /t REG_DWORD /d 0 /f | Out-Null; "
                "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsOneDriveResumeAllowed /t REG_DWORD /d 0 /f | Out-Null; "
            )
        return (
            f"taskkill.exe /F /IM '{exe_esc}' /T 2>$null | Out-Null; {extra}"
            f"reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /t REG_SZ /d 'C:\\Windows\\System32\\systray.exe' /f | Out-Null; "
            f"Write-Output '[OK] Proceso bloqueado (IFEO): {exe_esc}'"
        )
    if it.kind == "task":
        t_esc = it.nombre.replace("'", "''")
        if it.nombre.endswith("\\"):
            return f"Get-ScheduledTask -TaskPath '{t_esc.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null; Write-Output '[OK] Deshabilitada ruta: {t_esc}'"
        return f"schtasks.exe /Change /TN '{t_esc}' /DISABLE | Out-Null; Write-Output '[OK] Deshabilitada tarea: {t_esc}'"
    if it.kind == "reg" and it.extra_path:
        rn = re.sub(r"^HK(LM|CU):\\", r"HK\1\\", it.extra_path, flags=re.IGNORECASE)
        v = int(it.expected_dword)
        reg_ps = (
            f"reg.exe add '{rn}' /v '{it.nombre}' /t REG_DWORD /d {v} /f /reg:64 | Out-Null; "
            f"$ok = ((Get-ItemProperty -Path '{it.extra_path}' -Name '{it.nombre}' -ErrorAction SilentlyContinue).'{it.nombre}' -eq {v}); "
        )
        if rn.upper().startswith("HKLM\\"):
            reg_ps += (
                f"if (-not $ok) {{ $a = New-ScheduledTaskAction -Execute 'reg.exe' -Argument 'add \"{rn}\" /v \"{it.nombre}\" /t REG_DWORD /d {v} /f /reg:64'; "
                "$p = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
                "Register-ScheduledTask -TaskName 'TempDeterReg' -Action $a -Principal $p -Force | Out-Null; "
                "Start-ScheduledTask -TaskName 'TempDeterReg'; Start-Sleep -Milliseconds 900; "
                "Unregister-ScheduledTask -TaskName 'TempDeterReg' -Confirm:$false -ErrorAction SilentlyContinue }; "
            )
        return reg_ps + f"Write-Output '[OK] Politica aplicada: {it.nombre}={v}'"
    return None


def build_enable_cmd(it):
    if it.kind in SVC_KINDS:
        ps = f"Get-Service -Name '{svc_pattern(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Set-Service $_.Name -StartupType Automatic -ErrorAction SilentlyContinue; reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$($_.Name)\" /v Start /t REG_DWORD /d 2 /f | Out-Null; Start-Service $_.Name -ErrorAction SilentlyContinue; Write-Output \"[OK] Habilitado: $($_.Name)\" }}"
        if it.kind == "usr":
            ps += f"; reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{it.nombre}' /v Start /t REG_DWORD /d 2 /f | Out-Null"
        return ps
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        exe_esc = exe.replace("'", "''")
        return f"reg.exe delete 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /f 2>$null | Out-Null; Write-Output '[OK] Proceso desbloqueado (IFEO): {exe_esc}'"
    if it.kind == "task":
        t_esc = it.nombre.replace("'", "''")
        if it.nombre.endswith("\\"):
            return f"Get-ScheduledTask -TaskPath '{t_esc.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue | Enable-ScheduledTask | Out-Null; Write-Output '[OK] Habilitada ruta: {t_esc}'"
        return f"schtasks.exe /Change /TN '{t_esc}' /ENABLE | Out-Null; Write-Output '[OK] Habilitada tarea: {t_esc}'"
    return None


def build_stop_cmd(it):
    if it.kind in SVC_KINDS:
        return f"Get-Service -Name '{svc_pattern(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Write-Output \"[OK] Detenido: $($_.Name)\" }}"
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        return f"taskkill.exe /F /IM '{exe}' /T 2>$null | Out-Null; Write-Output '[OK] Proceso detenido: {exe}'"
    return None


def build_delete_cmd(it):
    if it.kind in SVC_KINDS:
        return f"Get-Service -Name '{svc_pattern(it)}' -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; sc.exe delete $_.Name | Out-Null; Write-Output \"[OK] Eliminado: $($_.Name)\" }}"
    if it.kind == "reg" and it.extra_path:
        return f"Remove-ItemProperty -Path '{it.extra_path}' -Name '{it.nombre}' -Force -ErrorAction SilentlyContinue; Write-Output '[OK] Politica eliminada: {it.nombre}'"
    return None


def eval_svcs(matches, exp_start, exp_lbl):
    if not matches:
        return False, False, "No instalado", "Servicio ausente"
    running = [n for n, st, _ in matches if st in (SERVICE_RUNNING, SERVICE_START_PENDING)]
    starts = [(n, read_service_start(n)) for n, _, _ in matches]
    altered = [f"{n}(Start={rs})" for n, rs in starts if rs is not None and rs < exp_start]
    if running:
        all_dis = all(rs == 4 for n, rs in starts if n in running and rs is not None) and any(rs == 4 for n, rs in starts if n in running)
        if all_dis:
            return False, True, "Pendiente de reinicio", "Start=4 · ya deshabilitado (se detendrá al reiniciar)"
        return True, bool(altered), "ACTIVO", "En ejecucion: " + ", ".join(running[:3])
    if altered:
        return False, True, "RE-HABILITADO", ", ".join(altered[:3])
    if any(rs == 4 for _, rs in starts) and exp_start == 3:
        return False, False, "Detenido (Deshabilitado)", "Start=4"
    return False, False, f"Detenido ({exp_lbl})", f"Start={exp_start}"


def eval_item(it, svcs, procs, cached_tasks, all_tasks_lower):
    if it.kind in ("sys", "man"):
        exp, lbl = (3, "Manual") if it.kind == "man" else (4, "Deshabilitado")
        matches = [v for k, v in svcs.items() if k.startswith(it.nombre[:-1].lower())] if it.nombre.endswith("*") else ([svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else [])
        return eval_svcs(matches, exp, lbl)
    if it.kind == "wild":
        needle = it.nombre.strip("*").lower()
        return eval_svcs([v for k, v in svcs.items() if needle in k], 4, "Deshabilitado")
    if it.kind == "usr":
        matches = [v for k, v in svcs.items() if k.startswith(it.nombre.lower())]
        tpl = read_service_start(it.nombre)
        active, re_en, est, det = eval_svcs(matches, 4, "Deshabilitado")
        if tpl is not None and tpl != 4:
            return active, True, est if active else "Plantilla alterada", (det + " | " if det else "") + f"Plantilla Start={tpl}"
        if not matches and tpl is not None:
            return False, False, "Bloqueado (Plantilla)", "Start=4"
        return active, re_en, est, det
    if it.kind == "proc":
        pids = procs.get(it.nombre.lower())
        if pids:
            return True, False, "ACTIVO", "PID: " + ", ".join(map(str, pids[:4]))
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        dbg = read_reg_value(rf"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}", "Debugger")
        return (False, False, "Detenido (Bloqueado IFEO)", "IFEO Debugger activo") if dbg else (False, False, "Detenido", "Sin procesos")
    if it.kind == "task":
        if not it.nombre.endswith("\\"):
            code = all_tasks_lower.get(it.nombre.lower())
            if code is None:
                return False, False, "No instalado", "Tarea eliminada o ausente"
            if code == "DIS":
                return False, False, "Deshabilitada", "Tarea deshabilitada"
            if code == "RUN":
                return True, False, "ACTIVO (Tarea)", "En ejecución"
            return False, False, "Habilitada", "Lista / programada"
        issues = cached_tasks.get(it.nombre, [])
        if not issues:
            return False, False, "Deshabilitada", "Sin tareas activas"
        any_run = any(x.startswith("RUN:") for x in issues)
        return any_run, not any_run, "ACTIVO (Tarea)" if any_run else "RE-HABILITADA", ", ".join(x[4:] for x in issues[:3])
    val = read_reg_dword(it.extra_path, it.nombre)
    if val is not None and val == it.expected_dword:
        return False, False, "Bloqueada", f"Valor={val}"
    return True, True, "ALTERADA", f"Esperado={it.expected_dword}, Actual={val if val is not None else 'ausente'}"


def neutralize_item(it, svcs):
    did_act = False
    if it.kind in ("sys", "wild", "usr"):
        if it.kind == "wild":
            needle = it.nombre.strip("*").lower()
            names = [v[0] for k, v in svcs.items() if needle in k and v[1] in (SERVICE_RUNNING, SERVICE_START_PENDING)]
        elif it.kind == "usr":
            names = [v[0] for k, v in svcs.items() if k.startswith(it.nombre.lower()) and v[1] in (SERVICE_RUNNING, SERVICE_START_PENDING)]
        else:
            hit = svcs.get(it.nombre.lower())
            names = [hit[0]] if hit and hit[1] in (SERVICE_RUNNING, SERVICE_START_PENDING) else []
        for svc_name in names:
            run_cmd_silent(["sc.exe", "stop", svc_name])
            if run_cmd_silent(["sc.exe", "config", svc_name, "start=", "disabled"]):
                did_act = True
    elif it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        did_act = run_cmd_silent(["taskkill.exe", "/F", "/IM", exe, "/T"])
    return did_act


def force_stop_item(it, svcs, procs):
    did_act = False
    if it.kind == "proc":
        for pid in procs.get(it.nombre.lower(), []):
            if terminate_pid(pid):
                did_act = True
        if not did_act:
            exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
            did_act = run_cmd_silent(["taskkill.exe", "/F", "/IM", exe, "/T"])
        return did_act
    if it.kind in SVC_KINDS:
        if it.kind == "wild":
            needle = it.nombre.strip("*").lower()
            matches = [v for k, v in svcs.items() if needle in k]
        elif it.kind == "usr" or it.nombre.endswith("*"):
            pref = it.nombre.rstrip("*").lower()
            matches = [v for k, v in svcs.items() if k.startswith(pref)]
        else:
            matches = [svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else []
        for svc_name, st, _ in matches:
            if st in (SERVICE_RUNNING, SERVICE_START_PENDING) and run_cmd_silent(["sc.exe", "stop", svc_name]):
                did_act = True
    return did_act


def discover_and_persist_items(items, lock, discovery_store, svcs, all_tasks):
    """Descubre servicios no esenciales activos y tareas programadas, persistiendo su fecha de descubrimiento."""
    added_svcs, added_tasks = 0, 0
    now_ts = time.time()
    with lock:
        existing_keys = {it.key.lower() for it in items}
        existing_names = {it.nombre.lower() for it in items if it.kind in SVC_KINDS}
        usr_prefixes = [it.nombre.lower() for it in items if it.kind == "usr"]
        wild_needles = [it.nombre.strip("*").lower() for it in items if it.kind in ("wild", "man") and "*" in it.nombre]

        for low, (real_name, state, _pid) in sorted(svcs.items()):
            if state not in (SERVICE_RUNNING, SERVICE_START_PENDING):
                continue
            base_low = low.split("_")[0]
            if low in CORE_WINDOWS_SERVICES or base_low in CORE_WINDOWS_SERVICES:
                continue
            if low in existing_names or any(low.startswith(p) for p in usr_prefixes) or any(w in low for w in wild_needles):
                continue
            key = f"sys:{real_name}"
            if key.lower() in existing_keys:
                continue
            it = AuditItem(key, real_name, "Detectado activo (PC)", "sys", expected_dword=4)
            entry, _ = discovery_store.record(key, real_name, "sys", "Detectado activo (PC)", discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            existing_names.add(low)
            added_svcs += 1

        folder_prefixes = [it.nombre.lower() for it in items if it.kind == "task" and it.nombre.endswith("\\")]
        for full_name in sorted(all_tasks.keys(), key=str.lower):
            low_fn = full_name.lower()
            if "nesasioautostart" in low_fn or f"task:{low_fn}" in existing_keys:
                continue
            key = f"task:{full_name}"
            if any(low_fn.startswith(fp) for fp in folder_prefixes) and not discovery_store.baseline_done:
                discovery_store.record(key, full_name, "task", "Tarea descubierta (PC)", discovered_auto=False, now_ts=now_ts)
                continue
            it = AuditItem(key, full_name, "Tarea descubierta (PC)", "task")
            entry, _ = discovery_store.record(key, full_name, "task", "Tarea descubierta (PC)", discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            added_tasks += 1

        for it in items:
            if it.estado not in ("No instalado", "Pendiente"):
                entry, _ = discovery_store.record(it.key, it.nombre, it.kind, it.categoria, discovered_auto=it.categoria in ("Detectado activo (PC)", "Tarea descubierta (PC)"), now_ts=now_ts)
            else:
                entry = discovery_store.get(it.key)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)

    if not discovery_store.baseline_done:
        discovery_store.mark_baseline_complete(now_ts=now_ts)
    else:
        discovery_store.flush(force=bool(added_svcs or added_tasks))
    return added_svcs, added_tasks
