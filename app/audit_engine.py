import os
import re
import time

from brute_discovery import run_brute_force_sweep
from catalogs import CORE_WINDOWS_SERVICES, get_item_impact, get_service_category
from discovery_store import format_discovery_age
from shield_rules import evaluate_shield
from win_api import (
    SERVICE_RUNNING,
    SERVICE_START_PENDING,
    format_hms,
    get_service_metadata,
    read_reg_dword,
    read_reg_value,
    read_service_start,
    run_cmd_silent,
    terminate_pid,
)

SVC_KINDS = ("sys", "wild", "man", "usr")

PS_BATCH_HELPERS = r"""
function Stop-NesasioService([string]$SvcName, [int]$MaxWaitSec = 5) {
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -eq 'Stopped') { return }
    Write-Output "@@WAIT|Solicitando cierre de $SvcName..."
    & sc.exe stop $SvcName 2>&1 | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastSec = 0
    while ($sw.Elapsed.TotalSeconds -lt $MaxWaitSec) {
        Start-Sleep -Milliseconds 250
        try { $s.Refresh() } catch { return }
        if ($s.Status -eq 'Stopped') { return }
        $sec = [int][Math]::Floor($sw.Elapsed.TotalSeconds)
        if ($sec -gt $lastSec) {
            $lastSec = $sec
            Write-Output "@@WAIT|Esperando cierre de $SvcName ($sec/${MaxWaitSec}s)..."
        }
    }
    Write-Output "[AVISO] $SvcName sigue deteniéndose tras ${MaxWaitSec}s (continuando...)"
}

function Start-NesasioService([string]$SvcName, [int]$MaxWaitSec = 4) {
    $s = Get-Service -Name $SvcName -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -eq 'Running') { return }
    Write-Output "@@WAIT|Solicitando inicio de $SvcName..."
    & sc.exe start $SvcName 2>&1 | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastSec = 0
    while ($sw.Elapsed.TotalSeconds -lt $MaxWaitSec) {
        Start-Sleep -Milliseconds 250
        try { $s.Refresh() } catch { return }
        if ($s.Status -eq 'Running') { return }
        $sec = [int][Math]::Floor($sw.Elapsed.TotalSeconds)
        if ($sec -gt $lastSec) {
            $lastSec = $sec
            Write-Output "@@WAIT|Esperando inicio de $SvcName ($sec/${MaxWaitSec}s)..."
        }
    }
    Write-Output "[AVISO] $SvcName sigue iniciándose tras ${MaxWaitSec}s (continuando...)"
}
""".strip()


def _sanitize_step_label(name):
    return str(name).replace("|", "/").replace("\r", " ").replace("\n", " ").replace('"', "'").strip()


def build_batch_ps_script(action_verb, entries):
    """Construye un script PowerShell en lote con marcadores @@STEP y helpers con timeout acotado."""
    total = len(entries)
    safe_verb = _sanitize_step_label(action_verb)
    parts = [PS_BATCH_HELPERS]
    for idx, (display_name, cmd) in enumerate(entries, start=1):
        safe_name = _sanitize_step_label(display_name)
        parts.append(
            f'Write-Output "@@STEP|{idx}|{total}|{safe_verb}|{safe_name}"\n'
            "try {\n"
            f"    {cmd}\n"
            "} catch {\n"
            f'    Write-Output "[ERROR] {safe_name}: $($_.Exception.Message)"\n'
            "}"
        )
    return "\n".join(parts)


class AuditItem:
    __slots__ = (
        "active_seconds",
        "auto_disables",
        "auto_stops",
        "categoria",
        "descubierto",
        "detalle",
        "display_name",
        "estado",
        "expected_dword",
        "extra_path",
        "first_seen_ts",
        "image_path",
        "impacto",
        "inicios",
        "is_active_now",
        "is_re_enabled",
        "key",
        "kind",
        "meta_loaded",
        "nombre",
        "shield_info",
        "svc_start",
        "svc_type",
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
        self.auto_disables = 0
        self.active_seconds = 0.0
        self.ultimo_inicio = "-"
        self.is_active_now = False
        self.is_re_enabled = False
        self.was_active = False
        self.svc_type = None
        self.svc_start = None
        self.image_path = ""
        self.display_name = ""
        self.meta_loaded = False
        self.shield_info = evaluate_shield(
            nombre, kind, core_services=CORE_WINDOWS_SERVICES,
        )
        if self.shield_info:
            self.impacto = _format_shielded_impact(nombre, kind, self.shield_info)

    def reset(self):
        self.inicios = 0
        self.auto_stops = 0
        self.auto_disables = 0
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


def _format_shielded_impact(nombre, kind, shield_info):
    specific = get_item_impact(nombre, kind)
    generic = (
        "Impacto bajo / servicio opcional",
        "Sin impacto en uso normal (telemetria, diagnostico o updater)",
        "Sin impacto en uso normal (tarea de telemetria o mantenimiento)",
        "Bloquea telemetria, sugerencias o funciones en segundo plano",
    )
    if specific and specific not in generic:
        return f"[SYSTEM BLINDADO] {specific}"
    return f"[SYSTEM BLINDADO] {shield_info['reason']}"


def is_item_shielded(it):
    """Devuelve True si el elemento está blindado como [SYSTEM] y no admite acciones."""
    if it is None:
        return True
    return bool(getattr(it, "shield_info", None))


def refresh_item_shield(it, svc_type=None, svc_start=None, image_path="", display_name=""):
    """Actualiza el blindaje [SYSTEM] usando metadatos reales del Registro y palabras clave críticas."""
    if svc_type is not None:
        it.svc_type = svc_type
    if svc_start is not None:
        it.svc_start = svc_start
    if image_path:
        it.image_path = image_path
    if display_name:
        it.display_name = display_name
    info = evaluate_shield(
        it.nombre,
        it.kind,
        svc_type=it.svc_type,
        svc_start=it.svc_start,
        image_path=it.image_path,
        display_name=it.display_name,
        core_services=CORE_WINDOWS_SERVICES,
    )
    it.shield_info = info
    if info:
        it.impacto = _format_shielded_impact(it.nombre, it.kind, info)
        if it.categoria == "Detectado activo (PC)" and info.get("category"):
            it.categoria = info["category"]
    return info


def svc_pattern(it):
    return (f"{it.nombre}*" if it.kind == "usr" else it.nombre).replace("'", "''")


def build_disable_cmd(it, allow_override=False):
    if (is_item_shielded(it) and not allow_override) or it.kind == "asep":
        return None
    if it.kind in SVC_KINDS:
        pat, tpl = svc_pattern(it), it.nombre.replace("'", "''")
        ps = (
            f"$__svcs = @(Get-Service -Name '{pat}' -ErrorAction SilentlyContinue); "
            f"if ($__svcs.Count -eq 0) {{ Write-Output '[ERROR] {tpl}: Servicio no encontrado o sin permisos' }}; "
            "$__svcs | ForEach-Object { "
            "$__n = $_.Name; $__errs = @(); "
            "if (Get-Command Stop-NesasioService -ErrorAction SilentlyContinue) { Stop-NesasioService $__n } else { Stop-Service $__n -Force -ErrorAction SilentlyContinue }; "
            "try { Set-Service $__n -StartupType Disabled -ErrorAction Stop } catch { $__errs += $_.Exception.Message }; "
            "$__scOut = (& sc.exe config $__n start= disabled 2>&1 | Out-String).Trim(); $__scRc = $LASTEXITCODE; "
            "if ($__scRc -ne 0) { $__errs += \"sc config ($__scRc): $__scOut\" }; "
            "& sc.exe failure $__n reset= 0 actions= \"\" 2>&1 | Out-Null; "
            "$r = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $__n; "
            "if (Test-Path $r) { "
            "try { Set-ItemProperty $r -Name Start -Value 4 -Type DWord -Force -ErrorAction Stop } catch { $__errs += $_.Exception.Message }; "
            "Set-ItemProperty $r -Name DelayedAutostart -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue; "
            "Remove-Item ($r + '\\TriggerInfo') -Recurse -Force -ErrorAction SilentlyContinue }; "
            "$__chk = (Get-ItemProperty -Path $r -Name Start -ErrorAction SilentlyContinue).Start; "
            "if ($__chk -ne 4) { "
            "$__why = if ($__errs.Count) { ($__errs -join ' | ') } else { 'Acceso denegado / protegido por Windows' }; "
            "Write-Output \"[ERROR] ${__n}: No se pudo deshabilitar (Start=$__chk) — $__why\" "
            "} else { Write-Output \"[OK] Deshabilitado servicio: $__n (Start=4)\" } }"
        )
        if it.kind == "usr":
            ps += (
                f"; $__ro = (& reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{tpl}' /v Start /t REG_DWORD /d 4 /f 2>&1 | Out-String).Trim(); "
                f"if ($LASTEXITCODE -ne 0) {{ Write-Output \"[ERROR] {tpl} (plantilla): $__ro\" }}"
            )
        return ps
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        exe_esc = exe.replace("'", "''")
        extra = ""
        if it.nombre.lower() == "crossdeviceresume":
            extra = (
                "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsResumeAllowed /t REG_DWORD /d 0 /f 2>&1 | Out-Null; "
                "reg.exe add 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CrossDeviceResume\\Configuration' /v IsOneDriveResumeAllowed /t REG_DWORD /d 0 /f 2>&1 | Out-Null; "
            )
        return (
            f"taskkill.exe /F /IM '{exe_esc}' /T 2>$null | Out-Null; {extra}"
            f"$__ro = (& reg.exe add 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /t REG_SZ /d 'C:\\Windows\\System32\\systray.exe' /f 2>&1 | Out-String).Trim(); "
            f"if ($LASTEXITCODE -ne 0) {{ Write-Output \"[ERROR] {exe_esc} (IFEO): código $LASTEXITCODE — $__ro\" }} "
            f"else {{ Write-Output '[OK] Proceso bloqueado (IFEO): {exe_esc}' }}"
        )
    if it.kind == "task":
        t_esc = it.nombre.replace("'", "''")
        if it.nombre.endswith("\\"):
            return (
                f"$__ts = @(Get-ScheduledTask -TaskPath '{t_esc.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue); "
                "if ($__ts.Count -eq 0) { Write-Output '[AVISO] Sin tareas en ruta' }; "
                "$__ts | ForEach-Object { try { Disable-ScheduledTask -InputObject $_ -ErrorAction Stop | Out-Null; Write-Output \"[OK] Deshabilitada: $($_.TaskName)\" } "
                "catch { Write-Output \"[ERROR] $($_.TaskName): $($_.Exception.Message)\" } }"
            )
        return (
            f"$__to = (& schtasks.exe /Change /TN '{t_esc}' /DISABLE 2>&1 | Out-String).Trim(); $__trc = $LASTEXITCODE; "
            f"if ($__trc -ne 0) {{ Write-Output \"[ERROR] {t_esc}: código $__trc — $__to\" }} "
            f"else {{ $__st = (& schtasks.exe /Query /TN '{t_esc}' /FO CSV /NH 2>$null | Out-String).Trim(); "
            f"if ($__st -match 'Deshabilitad|Disabled') {{ Write-Output '[OK] Deshabilitada y verificada tarea: {t_esc}' }} "
            f"else {{ Write-Output \"[ERROR] {t_esc}: Windows no confirmó estado Deshabilitada ($__st)\" }} }}"
        )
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


def build_enable_cmd(it, allow_override=False):
    if (is_item_shielded(it) and not allow_override) or it.kind == "asep":
        return None
    if it.kind in SVC_KINDS:
        pat, tpl = svc_pattern(it), it.nombre.replace("'", "''")
        ps = (
            f"$__svcs = @(Get-Service -Name '{pat}' -ErrorAction SilentlyContinue); "
            f"if ($__svcs.Count -eq 0) {{ Write-Output '[ERROR] {tpl}: Servicio no encontrado o sin permisos' }}; "
            "$__svcs | ForEach-Object { "
            "$__n = $_.Name; "
            "$__ro = (& reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\$__n\" /v Start /t REG_DWORD /d 2 /f 2>&1 | Out-String).Trim(); $__rc = $LASTEXITCODE; "
            "Set-Service $__n -StartupType Automatic -ErrorAction SilentlyContinue; "
            "if ($__rc -ne 0) { Write-Output \"[ERROR] ${__n}: No se pudo habilitar ($__rc) — $__ro\" } else { "
            "if (Get-Command Start-NesasioService -ErrorAction SilentlyContinue) { Start-NesasioService $__n } else { Start-Service $__n -ErrorAction SilentlyContinue }; "
            "Write-Output \"[OK] Habilitado: $__n\" } }"
        )
        if it.kind == "usr":
            ps += (
                f"; $__ro = (& reg.exe add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\{tpl}' /v Start /t REG_DWORD /d 2 /f 2>&1 | Out-String).Trim(); "
                f"if ($LASTEXITCODE -ne 0) {{ Write-Output \"[ERROR] {tpl} (plantilla): $__ro\" }}"
            )
        return ps
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        exe_esc = exe.replace("'", "''")
        return (
            f"$__ro = (& reg.exe delete 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe_esc}' /v Debugger /f 2>&1 | Out-String).Trim(); "
            f"if ($LASTEXITCODE -ne 0 -and $__ro -notmatch 'no pudo encontrar|unable to find') {{ Write-Output \"[ERROR] {exe_esc}: código $LASTEXITCODE — $__ro\" }} "
            f"else {{ Write-Output '[OK] Proceso desbloqueado (IFEO): {exe_esc}' }}"
        )
    if it.kind == "task":
        t_esc = it.nombre.replace("'", "''")
        if it.nombre.endswith("\\"):
            return (
                f"Get-ScheduledTask -TaskPath '{t_esc.rstrip(chr(92))}\\*' -ErrorAction SilentlyContinue | ForEach-Object {{ "
                "try { Enable-ScheduledTask -InputObject $_ -ErrorAction Stop | Out-Null; Write-Output \"[OK] Habilitada: $($_.TaskName)\" } "
                "catch { Write-Output \"[ERROR] $($_.TaskName): $($_.Exception.Message)\" } }"
            )
        return (
            f"$__to = (& schtasks.exe /Change /TN '{t_esc}' /ENABLE 2>&1 | Out-String).Trim(); "
            f"if ($LASTEXITCODE -ne 0) {{ Write-Output \"[ERROR] {t_esc}: código $LASTEXITCODE — $__to\" }} "
            f"else {{ Write-Output '[OK] Habilitada tarea: {t_esc}' }}"
        )
    return None


def build_stop_cmd(it, allow_override=False):
    if (is_item_shielded(it) and not allow_override) or it.kind == "asep":
        return None
    if it.kind in SVC_KINDS:
        pat, tpl = svc_pattern(it), it.nombre.replace("'", "''")
        return (
            f"$__svcs = @(Get-Service -Name '{pat}' -ErrorAction SilentlyContinue); "
            f"if ($__svcs.Count -eq 0) {{ Write-Output '[ERROR] {tpl}: Servicio no encontrado o sin permisos' }}; "
            "$__svcs | ForEach-Object { "
            "$__n = $_.Name; "
            "if (Get-Command Stop-NesasioService -ErrorAction SilentlyContinue) { Stop-NesasioService $__n } else { Stop-Service $__n -Force -ErrorAction SilentlyContinue }; "
            "$__after = Get-Service -Name $__n -ErrorAction SilentlyContinue; "
            "if ($__after -and $__after.Status -eq 'Running') { Write-Output \"[ERROR] ${__n}: No se pudo detener (sigue activo o sin permisos)\" } "
            "else { Write-Output \"[OK] Detenido: $__n\" } }"
        )
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        exe_no = exe[:-4] if exe.lower().endswith(".exe") else exe
        return (
            f"$__ko = (& taskkill.exe /F /IM '{exe}' /T 2>&1 | Out-String).Trim(); $__krc = $LASTEXITCODE; "
            f"$__alive = @(Get-Process -Name '{exe_no}' -ErrorAction SilentlyContinue); "
            f"if ($__alive.Count -gt 0) {{ Write-Output \"[ERROR] {exe}: No se pudo cerrar (código $__krc) — $__ko\" }} "
            f"else {{ Write-Output '[OK] Proceso detenido: {exe}' }}"
        )
    return None


def build_delete_cmd(it, allow_override=False):
    if (is_item_shielded(it) and not allow_override) or it.kind == "asep":
        return None
    if it.kind in SVC_KINDS:
        pat, tpl = svc_pattern(it), it.nombre.replace("'", "''")
        return (
            f"$__svcs = @(Get-Service -Name '{pat}' -ErrorAction SilentlyContinue); "
            f"if ($__svcs.Count -eq 0) {{ Write-Output '[ERROR] {tpl}: Servicio no encontrado o sin permisos' }}; "
            "$__svcs | ForEach-Object { "
            "$__n = $_.Name; "
            "if (Get-Command Stop-NesasioService -ErrorAction SilentlyContinue) { Stop-NesasioService $__n } else { Stop-Service $__n -Force -ErrorAction SilentlyContinue }; "
            "$__do = (& sc.exe delete $__n 2>&1 | Out-String).Trim(); $__drc = $LASTEXITCODE; "
            "if ($__drc -ne 0) { Write-Output \"[ERROR] ${__n}: No se pudo eliminar (código $__drc) — $__do\" } "
            "else { Write-Output \"[OK] Eliminado: $__n\" } }"
        )
    if it.kind == "reg" and it.extra_path:
        return (
            f"try {{ Remove-ItemProperty -Path '{it.extra_path}' -Name '{it.nombre}' -Force -ErrorAction Stop; Write-Output '[OK] Politica eliminada: {it.nombre}' }} "
            f"catch {{ Write-Output \"[ERROR] {it.nombre}: $($_.Exception.Message)\" }}"
        )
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
    if it.kind in SVC_KINDS and not it.meta_loaded and "*" not in it.nombre:
        st_type, st_start, img, dname = get_service_metadata(it.nombre)
        it.meta_loaded = True
        refresh_item_shield(it, svc_type=st_type, svc_start=st_start, image_path=img, display_name=dname)
    if it.kind in ("sys", "man"):
        exp, lbl = (3, "Manual") if it.kind == "man" else (4, "Deshabilitado")
        matches = [v for k, v in svcs.items() if k.startswith(it.nombre[:-1].lower())] if it.nombre.endswith("*") else ([svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else [])
        active, re_en, est, det = eval_svcs(matches, exp, lbl)
        if it.shield_info:
            re_en = False
            trigs = ", ".join(it.shield_info.get("triggers", [])[:2])
            det = f"Blindado ({trigs}) · {det}" if trigs else f"Blindado [SYSTEM] · {det}"
        return active, re_en, est, det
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
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        dbg = read_reg_value(rf"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}", "Debugger")
        if pids:
            pid_txt = ", ".join(map(str, pids[:4]))
            if dbg:
                return True, True, "ACTIVO (IFEO pendiente)", f"Bloqueado en IFEO pero PID vivo: {pid_txt} (cerrar/reiniciar)"
            return True, False, "ACTIVO", "PID: " + pid_txt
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
    if it.kind == "asep":
        is_warn = "⚠" in it.categoria or "oculto" in it.categoria.lower()
        return False, is_warn, ("Oculto / Revisar" if is_warn else "Persistente (Solo lectura)"), it.detalle or it.extra_path or ""
    val = read_reg_dword(it.extra_path, it.nombre)
    if val is not None and val == it.expected_dword:
        return False, False, "Bloqueada", f"Valor={val}"
    return True, True, "ALTERADA", f"Esperado={it.expected_dword}, Actual={val if val is not None else 'ausente'}"


def neutralize_item(it, svcs):
    if is_item_shielded(it) or it.kind == "asep":
        return False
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
    if is_item_shielded(it) or it.kind == "asep":
        return False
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


def force_disable_item(it, svcs, all_tasks_lower=None):
    """Re-aplica deshabilitado/bloqueo en silencio (nunca toca elementos [SYSTEM] ni ASEP)."""
    if is_item_shielded(it) or it.kind == "asep":
        return False
    did_act = False
    if it.kind in SVC_KINDS:
        if it.kind == "wild":
            needle = it.nombre.strip("*").lower()
            matches = [v for k, v in svcs.items() if needle in k]
        elif it.kind == "usr" or it.nombre.endswith("*"):
            pref = it.nombre.rstrip("*").lower()
            matches = [v for k, v in svcs.items() if k.startswith(pref)]
        else:
            matches = [svcs[it.nombre.lower()]] if it.nombre.lower() in svcs else []
        if it.kind == "usr":
            tpl_start = read_service_start(it.nombre)
            if tpl_start is not None and tpl_start != 4:
                if run_cmd_silent(["reg.exe", "add", rf"HKLM\SYSTEM\CurrentControlSet\Services\{it.nombre}", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"]):
                    did_act = True
        for svc_name, st, _ in matches:
            cur_start = read_service_start(svc_name)
            is_run = st in (SERVICE_RUNNING, SERVICE_START_PENDING)
            if cur_start is not None and cur_start != 4:
                if run_cmd_silent(["sc.exe", "config", svc_name, "start=", "disabled"]):
                    did_act = True
                elif run_cmd_silent(["reg.exe", "add", rf"HKLM\SYSTEM\CurrentControlSet\Services\{svc_name}", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"]):
                    did_act = True
            if is_run and run_cmd_silent(["sc.exe", "stop", svc_name]):
                did_act = True
        return did_act
    if it.kind == "proc":
        exe = it.nombre if it.nombre.lower().endswith(".exe") else f"{it.nombre}.exe"
        dbg = read_reg_value(rf"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}", "Debugger")
        if not dbg:
            if run_cmd_silent(["reg.exe", "add", rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exe}", "/v", "Debugger", "/t", "REG_SZ", "/d", "systray.exe", "/f"]):
                did_act = True
        if run_cmd_silent(["taskkill.exe", "/F", "/IM", exe, "/T"]):
            did_act = True
        return did_act
    if it.kind == "task" and not it.nombre.endswith("\\"):
        if all_tasks_lower is not None:
            code = all_tasks_lower.get(it.nombre.lower())
            if code is None or code == "DIS":
                return False
        return run_cmd_silent(["schtasks.exe", "/Change", "/TN", it.nombre, "/DISABLE"])
    return False


def discover_and_persist_items(items, lock, discovery_store, svcs, all_tasks):
    """Descubre servicios activos, drivers (mostrados con blindaje [SYSTEM]) y tareas programadas."""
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
            if low in existing_names or any(low.startswith(p) for p in usr_prefixes) or any(w in low for w in wild_needles):
                continue
            key = f"sys:{real_name}"
            if key.lower() in existing_keys:
                continue
            st_type, st_start, img, dname = get_service_metadata(real_name)
            it = AuditItem(key, real_name, "Detectado activo (PC)", "sys", expected_dword=4)
            it.meta_loaded = True
            info = refresh_item_shield(it, svc_type=st_type, svc_start=st_start, image_path=img, display_name=dname)
            if info:
                cat = info.get("category") or "Driver / Sistema [SYSTEM]"
                it.categoria = cat
                it.expected_dword = st_start if isinstance(st_start, int) else 0
            entry, _ = discovery_store.record(key, real_name, "sys", it.categoria, discovered_auto=True, now_ts=now_ts)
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


def discover_brute_force(items, lock, discovery_store, svcs, all_tasks, include_wmi=True, sweep_result=None):
    """Descubrimiento exhaustivo de fuerza bruta (solo lectura):
    - Todos los servicios/drivers del Registro vs SCM (detecta detenidos y ocultos de SCM).
    - TaskCache\\Tree + System32\\Tasks vs schtasks (detecta tareas ocultas sin SD / Tarrask).
    - Autoruns ASEP: Run/RunOnce/RunOnceEx/Policies (x64+WOW64), Startup, IFEO, AppInit_DLLs,
      Winlogon, BootExecute, LSA Packages y suscripciones permanentes WMI.

    Devuelve dict con conteos: {svcs, hidden_svcs, tasks, hidden_tasks, aseps}.
    """
    added_svcs, added_tasks = discover_and_persist_items(items, lock, discovery_store, svcs, all_tasks)
    sweep = sweep_result if sweep_result is not None else run_brute_force_sweep(include_wmi=include_wmi)
    reg_svcs = sweep.get("reg_services", {})
    taskcache = sweep.get("taskcache", {})
    task_files = sweep.get("task_files", set())
    aseps = sweep.get("aseps", [])

    counts = {"svcs": added_svcs, "hidden_svcs": 0, "tasks": added_tasks, "hidden_tasks": 0, "aseps": 0}
    now_ts = time.time()
    scm_lower = {k.lower() for k in svcs.keys()}
    sch_lower = {k.lower() for k in all_tasks.keys()}

    with lock:
        existing_keys = {it.key.lower() for it in items}
        existing_names = {it.nombre.lower() for it in items if it.kind in SVC_KINDS}
        usr_prefixes = [it.nombre.lower() for it in items if it.kind == "usr"]
        wild_needles = [it.nombre.strip("*").lower() for it in items if it.kind in ("wild", "man") and "*" in it.nombre]

        # 1. Servicios / drivers en Registro (detenidos, manuales, deshabilitados u ocultos de SCM)
        for low, meta in sorted(reg_svcs.items()):
            if low in existing_names or any(low.startswith(p) for p in usr_prefixes) or any(w in low for w in wild_needles):
                continue
            real_name = meta["name"]
            key = f"sys:{real_name}"
            if key.lower() in existing_keys:
                continue
            svc_t = meta.get("type")
            is_user_tpl = isinstance(svc_t, int) and (svc_t & 0x40) != 0 and (svc_t & 0x80) == 0
            is_hidden_scm = (low not in scm_lower) and not is_user_tpl
            if is_hidden_scm:
                cat = "⚠ Servicio oculto (SCM)"
            elif is_user_tpl and low not in scm_lower:
                cat = "Plantilla per-user (Registro)"
            else:
                cat = "Detectado en Registro (PC)"
            it = AuditItem(key, real_name, cat, "sys", expected_dword=meta["start"] if isinstance(meta["start"], int) else 4)
            it.meta_loaded = True
            info = refresh_item_shield(
                it,
                svc_type=meta.get("type"),
                svc_start=meta.get("start"),
                image_path=meta.get("image_path") or "",
                display_name=meta.get("display_name") or "",
            )
            if info and not is_hidden_scm:
                it.categoria = info.get("category") or "Driver / Sistema [SYSTEM]"
                it.expected_dword = meta["start"] if isinstance(meta["start"], int) else 0
            if is_hidden_scm:
                it.detalle = f"Presente en Registro pero ausente en SCM · {meta.get('image_path') or ''}".strip()
                it.is_re_enabled = True
                counts["hidden_svcs"] += 1
            else:
                it.detalle = meta.get("image_path") or ""
                counts["svcs"] += 1
            entry, _ = discovery_store.record(key, real_name, "sys", it.categoria, discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            existing_names.add(low)

        # 2. TaskCache\Tree vs schtasks (detecta tareas ocultas con valor SD borrado / técnica Tarrask)
        for low_tp, tmeta in sorted(taskcache.items()):
            full_name = tmeta["path"]
            if "nesasioautostart" in low_tp or f"task:{low_tp}" in existing_keys:
                continue
            missing_sd = bool(tmeta.get("missing_sd"))
            not_in_sch = low_tp not in sch_lower
            if not missing_sd and not not_in_sch:
                continue
            key = f"asep:taskcache:{full_name}"
            if key.lower() in existing_keys:
                continue
            it = AuditItem(key, full_name, "⚠ Tarea oculta (sin SD)" if missing_sd else "⚠ Tarea oculta (TaskCache)", "asep")
            it.detalle = f"TaskCache ID={tmeta.get('id', '?')} · {'SD ausente (técnica Tarrask)' if missing_sd else 'Ausente en schtasks'}"
            it.impacto = "Tarea presente en Registro TaskCache pero oculta a schtasks.exe (solo lectura para auditoría)."
            it.is_re_enabled = True
            entry, _ = discovery_store.record(key, full_name, "asep", it.categoria, discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            counts["hidden_tasks"] += 1

        # 3. Archivos XML huérfanos en C:\Windows\System32\Tasks
        for xml_path in sorted(task_files, key=str.lower):
            low_xp = xml_path.lower()
            if "nesasioautostart" in low_xp or low_xp in sch_lower or f"task:{low_xp}" in existing_keys or f"asep:taskcache:{low_xp}" in existing_keys:
                continue
            key = f"asep:taskxml:{xml_path}"
            if key.lower() in existing_keys:
                continue
            it = AuditItem(key, xml_path, "⚠ Tarea XML (System32)", "asep")
            it.detalle = f"Archivo XML presente en System32\\Tasks pero no listado por schtasks"
            it.impacto = "Archivo de tarea programada huérfano o no visible vía API estándar (solo lectura)."
            it.is_re_enabled = True
            entry, _ = discovery_store.record(key, xml_path, "asep", it.categoria, discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            counts["hidden_tasks"] += 1

        # 4. Persistencia Autoruns (Run/RunOnce/Startup/IFEO/AppInit/Winlogon/BootExecute/LSA/WMI)
        for row in aseps:
            key = row["key"]
            if key.lower() in existing_keys:
                continue
            it = AuditItem(key, row["nombre"], row["categoria"], row["kind"], extra_path=row.get("extra_path"))
            it.detalle = row.get("detail") or ""
            it.estado = "Persistente (Solo lectura)" if row["kind"] == "asep" else "Registrado (Autorun)"
            if row.get("shield_critical"):
                it.shield_info = {
                    "shielded": True,
                    "badge": "SYSTEM",
                    "category": row["categoria"],
                    "reason": "Entrada crítica de arranque o autenticación de Windows. Visible para auditoría total, bloqueada para evitar daños.",
                    "triggers": [row.get("extra_path") or row["categoria"]],
                }
                it.impacto = f"[SYSTEM BLINDADO] {it.shield_info['reason']}"
            else:
                it.impacto = f"Punto de persistencia detectado en {row.get('extra_path') or row['categoria']}."
            entry, _ = discovery_store.record(key, row["nombre"], row["kind"], row["categoria"], discovered_auto=True, now_ts=now_ts)
            if entry:
                it.first_seen_ts, it.descubierto = entry["first_seen_ts"], format_discovery_age(entry, now_ts)
            items.append(it)
            existing_keys.add(key.lower())
            counts["aseps"] += 1

    discovery_store.flush(force=any(counts.values()))
    return counts
