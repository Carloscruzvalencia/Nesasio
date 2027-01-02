"""Motor de consulta enriquecida de Tareas Programadas (solo lectura + utilidades).

Combina:
  - Get-ScheduledTask + Get-ScheduledTaskInfo (vía JSON único de PowerShell):
    Autor, cuenta de ejecución, RunLevel, fecha de creación (Date), descripción,
    triggers legibles, acciones (Execute + Arguments / COM), próxima/última ejecución y resultado.
  - Verificación de firma digital Authenticode + catálogos .cat (vía proc_inspect.verify_file_signature).
  - Cruce forense con brute_discovery (TaskCache\\Tree sin SD / Tarrask + System32\\Tasks XML huérfanos).
"""

import json
import logging
import os
import re
import subprocess
import time

from brute_discovery import scan_taskcache_tree, scan_tasks_directory
from proc_inspect import verify_file_signature

_LOG = logging.getLogger("nesasio")

_TASK_RESULT_MAP = {
    0: "OK (0x0)",
    1: "Error / función incorrecta (0x1)",
    2: "Archivo no encontrado (0x2)",
    267009: "En ejecución (0x41301)",
    267010: "Deshabilitada (0x41302)",
    267011: "Aún no se ha ejecutado (0x41303)",
    267014: "Detenida por el usuario (0x41306)",
    2147942405: "Acceso denegado (0x80070005)",
    2147942402: "Archivo no encontrado (0x80070002)",
    2147942403: "Ruta no encontrada (0x80070003)",
    2147943467: "Instancia en ejecución (0x8007042B)",
    2147946720: "Operación cancelada (0x800710E0)",
    4294967295: "Terminada / error genérico (0xFFFFFFFF)",
}

_TRIGGER_LABELS = {
    "MSFT_TaskBootTrigger": "Al arrancar Windows",
    "MSFT_TaskLogonTrigger": "Al iniciar sesión",
    "MSFT_TaskDailyTrigger": "Diario",
    "MSFT_TaskWeeklyTrigger": "Semanal",
    "MSFT_TaskMonthlyTrigger": "Mensual",
    "MSFT_TaskMonthlyDOWTrigger": "Mensual (día semana)",
    "MSFT_TaskTimeTrigger": "Una vez / hora fija",
    "MSFT_TaskIdleTrigger": "En inactividad",
    "MSFT_TaskEventTrigger": "Por evento",
    "MSFT_TaskRegistrationTrigger": "Al crear/modificar",
    "MSFT_TaskSessionStateChangeTrigger": "Cambio de sesión",
}

_STATE_MAP = {
    0: "Desconocido",
    1: "Deshabilitada",
    2: "En cola",
    3: "Lista",
    4: "En ejecución",
    "Unknown": "Desconocido",
    "Disabled": "Deshabilitada",
    "Queued": "En cola",
    "Ready": "Lista",
    "Running": "En ejecución",
}

_SHIELD_TASK_PREFIXES = (
    "\\microsoft\\windows\\windows defender\\",
    "\\microsoft\\windows\\bitlocker\\",
    "\\microsoft\\windows\\tpm\\",
    "\\microsoft\\windows\\systemrestore\\",
    "\\microsoft\\windows\\recoveryenvironment\\",
    "\\microsoft\\windows\\diskdiagnostic\\",
    "\\microsoft\\windows\\chkdsk\\",
    "\\microsoft\\windows\\plug and play\\",
)


def is_critical_task(full_path):
    """Identifica tareas críticas de seguridad/recuperación/arranque de Windows (blindadas [SYSTEM])."""
    low = str(full_path or "").lower()
    return any(low.startswith(p) for p in _SHIELD_TASK_PREFIXES)


def verify_task_disabled_status(task_dict, xml_text="", running_exes=None):
    """Verifica con varias señales si una tarea está realmente desactivada.

    Devuelve (verdict_label, checks_lines, is_verified_disabled).
    """
    state = str((task_dict or {}).get("state") or "")
    anomaly = str((task_dict or {}).get("anomaly") or "")
    exe_res = str((task_dict or {}).get("exe_resolved") or "")
    checks = []
    ok = True

    if state == "Deshabilitada":
        checks.append("✔ API (Get-ScheduledTask): Deshabilitada")
    else:
        checks.append(f"✘ API (Get-ScheduledTask): {state or 'Desconocido'}")
        ok = False

    if xml_text:
        m_en = re.search(r"<Enabled>\s*(true|false)\s*</Enabled>", xml_text, re.IGNORECASE)
        if m_en:
            val = m_en.group(1).lower()
            if val == "false":
                checks.append("✔ XML (<Settings><Enabled>): false")
            else:
                checks.append("✘ XML (<Settings><Enabled>): true (sigue habilitada en XML)")
                ok = False
        else:
            checks.append("ℹ XML (<Settings><Enabled>): no explícito (Windows asume true)")
            if state != "Deshabilitada":
                ok = False
    else:
        checks.append("ℹ XML: no disponible o acceso restringido")

    if anomaly:
        checks.append(f"✘ Integridad TaskCache/XML: {anomaly}")
        ok = False
    else:
        checks.append("✔ Integridad TaskCache/XML: sin anomalías")

    exe_name = os.path.basename(exe_res).lower() if exe_res else ""
    if exe_name and running_exes is not None:
        base_no_ext = exe_name[:-4] if exe_name.endswith(".exe") else exe_name
        if exe_name in running_exes or base_no_ext in running_exes:
            checks.append(f"⚠ Proceso en ejecución ahora: {os.path.basename(exe_res)}")
            ok = False
        else:
            checks.append(f"✔ Ejecutable inactivo: {os.path.basename(exe_res)}")

    if ok:
        return "✔ Confirmada (Deshab.)", checks, True
    if anomaly:
        return "⚠ Anomalía / Revisar", checks, False
    if state == "Deshabilitada":
        return "⚠ Deshab. parcial", checks, False
    return f"✘ {state or 'Activa'}", checks, False


def format_task_result(code):
    """Traduce un código numérico de LastTaskResult a texto legible con hex."""
    if code is None or code == "":
        return "-"
    try:
        num = int(code) & 0xFFFFFFFF
    except (ValueError, TypeError):
        return str(code)
    if num in _TASK_RESULT_MAP:
        return _TASK_RESULT_MAP[num]
    return f"0x{num:X}"


def format_triggers_summary(triggers):
    """Convierte la lista de triggers (dicts) en un resumen legible de cuándo se activa la tarea."""
    if not triggers:
        return "Sin desencadenadores"
    if isinstance(triggers, dict):
        triggers = [triggers]
    parts = []
    for tg in triggers:
        if not isinstance(tg, dict):
            continue
        cls = str(tg.get("Class") or "").strip()
        lbl = _TRIGGER_LABELS.get(cls, cls.replace("MSFT_Task", "").replace("Trigger", "") or "Trigger")
        start = str(tg.get("StartBoundary") or "").strip()
        if "T" in start and cls in ("MSFT_TaskDailyTrigger", "MSFT_TaskWeeklyTrigger", "MSFT_TaskTimeTrigger", "MSFT_TaskMonthlyTrigger"):
            hhmm = start.split("T", 1)[1][:5]
            lbl = f"{lbl} ({hhmm})"
        rep = str(tg.get("Repetition") or "").strip()
        if rep:
            lbl = f"{lbl} · c/{rep}"
        if tg.get("Enabled") is False:
            lbl = f"{lbl} [off]"
        parts.append(lbl)
    if not parts:
        return "Sin desencadenadores"
    if len(parts) > 2:
        return f"{parts[0]}; {parts[1]} (+{len(parts) - 2})"
    return "; ".join(parts)


def resolve_executable_path(exe_raw):
    """Expande variables de entorno y comillas para localizar el binario real en disco."""
    s = str(exe_raw or "").strip().strip('"')
    if not s:
        return ""
    exp = os.path.expandvars(s)
    if os.path.isfile(exp):
        return exp
    # Si trae argumentos sin comillas o es un comando corto (ej. rundll32.exe, cmd.exe)
    head = exp.split(" ", 1)[0].strip('"')
    if os.path.isfile(head):
        return head
    wd = os.environ.get("WINDIR", r"C:\Windows")
    for base in (os.path.join(wd, "System32"), wd, os.path.join(wd, "SysWOW64")):
        cand = os.path.join(base, head)
        if os.path.isfile(cand):
            return cand
        if not head.lower().endswith(".exe") and os.path.isfile(cand + ".exe"):
            return cand + ".exe"
    return exp


def format_iso_date(raw):
    """Convierte fecha ISO/CIM de Windows a dd/mm/YYYY HH:MM legible."""
    s = str(raw or "").strip()
    if not s or s.startswith("0001") or s.startswith("1999-11-30"):
        return "-"
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})", s)
    if m:
        y, mo, d, hh, mm = m.groups()
        return f"{d}/{mo}/{y} {hh}:{mm}"
    return s[:19]


def top_folder_of(task_path):
    """Devuelve la carpeta raíz de primer nivel (ej. '\\Microsoft', '\\GoogleSystem', '\\')."""
    p = str(task_path or "\\").strip()
    parts = [seg for seg in p.split("\\") if seg]
    return f"\\{parts[0]}" if parts else "\\"


def _iso_rep(interval):
    m = re.match(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$", str(interval or ""))
    if not m:
        return ""
    d, h, mn = m.groups()
    out = []
    if d:
        out.append(f"{d}d")
    if h:
        out.append(f"{h}h")
    if mn:
        out.append(f"{mn}m")
    return "".join(out)


def query_all_tasks_detailed(timeout=20, include_signatures=True, include_forensics=True):
    """Consulta TODAS las tareas programadas con metadatos completos y cruce forense TaskCache/XML."""
    ps = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$items = @()
Get-ScheduledTask | ForEach-Object {
    $t = $_
    $info = Get-ScheduledTaskInfo -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction SilentlyContinue
    $trigs = @()
    foreach ($tg in @($t.Triggers)) {
        if (-not $tg) { continue }
        $rep = if ($tg.Repetition -and $tg.Repetition.Interval) { [string]$tg.Repetition.Interval } else { '' }
        $trigs += [PSCustomObject]@{
            Class = [string]$tg.CimClass.CimClassName
            StartBoundary = [string]$tg.StartBoundary
            Enabled = [bool]$tg.Enabled
            Repetition = $rep
        }
    }
    $acts = @()
    foreach ($ac in @($t.Actions)) {
        if (-not $ac) { continue }
        $exe = if ($ac.Execute) { [string]$ac.Execute } elseif ($ac.ClassId) { "COM: " + [string]$ac.ClassId } else { '' }
        $acts += [PSCustomObject]@{
            Execute = $exe
            Arguments = [string]$ac.Arguments
            WorkingDirectory = [string]$ac.WorkingDirectory
        }
    }
    $nextStr = if ($info -and $info.NextRunTime) { $info.NextRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' }
    $lastStr = if ($info -and $info.LastRunTime) { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' }
    $resCode = if ($info) { $info.LastTaskResult } else { $null }
    $items += [PSCustomObject]@{
        TaskPath = [string]$t.TaskPath
        TaskName = [string]$t.TaskName
        State = [string]$t.State
        Author = [string]$t.Author
        Date = [string]$t.Date
        Description = [string]$t.Description
        UserId = [string]$t.Principal.UserId
        RunLevel = [string]$t.Principal.RunLevel
        Hidden = [bool]$t.Settings.Hidden
        Triggers = $trigs
        Actions = $acts
        NextRun = $nextStr
        LastRun = $lastStr
        LastResult = $resCode
    }
}
ConvertTo-Json -InputObject @($items) -Depth 5 -Compress
""".strip()

    tasks = []
    seen_lower = set()
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
            check=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = (cp.stdout or "").strip()
        if raw and raw != "[]":
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            sig_cache = {}
            for row in parsed:
                tpath = str(row.get("TaskPath") or "\\")
                tname = str(row.get("TaskName") or "")
                full_path = (tpath if tpath.endswith("\\") else tpath + "\\") + tname
                seen_lower.add(full_path.lower())

                raw_trigs = row.get("Triggers") or []
                if isinstance(raw_trigs, dict):
                    raw_trigs = [raw_trigs]
                for tg in raw_trigs:
                    if isinstance(tg, dict) and tg.get("Repetition"):
                        tg["Repetition"] = _iso_rep(tg["Repetition"])

                raw_acts = row.get("Actions") or []
                if isinstance(raw_acts, dict):
                    raw_acts = [raw_acts]
                primary_exe = ""
                primary_args = ""
                act_parts = []
                for ac in raw_acts:
                    ex = str(ac.get("Execute") or "").strip()
                    ar = str(ac.get("Arguments") or "").strip()
                    if ex and not primary_exe:
                        primary_exe, primary_args = ex, ar
                    if ex:
                        act_parts.append(f"{ex} {ar}".strip())

                resolved = "" if primary_exe.startswith("COM:") else resolve_executable_path(primary_exe)
                sig_txt = "N/A (COM)" if primary_exe.startswith("COM:") else "N/A"
                if include_signatures and resolved:
                    low_r = resolved.lower()
                    if low_r not in sig_cache:
                        if os.path.isfile(resolved):
                            sig_cache[low_r] = verify_file_signature(resolved)
                        else:
                            sig_cache[low_r] = "Archivo ausente"
                    sig_txt = sig_cache[low_r]

                state_raw = row.get("State")
                author = str(row.get("Author") or "").strip()
                user_id = str(row.get("UserId") or "").strip()
                who = author if author else (user_id or "-")
                if author and user_id and user_id.lower() not in author.lower():
                    who = f"{author} ({user_id})"

                tasks.append({
                    "full_path": full_path,
                    "task_path": tpath,
                    "name": tname,
                    "folder": top_folder_of(tpath),
                    "state": _STATE_MAP.get(state_raw, str(state_raw)),
                    "author": author,
                    "user_id": user_id,
                    "who": who,
                    "run_level": str(row.get("RunLevel") or ""),
                    "hidden_flag": bool(row.get("Hidden", False)),
                    "created": format_iso_date(row.get("Date")),
                    "description": str(row.get("Description") or "").strip(),
                    "triggers_text": format_triggers_summary(raw_trigs),
                    "triggers_raw": raw_trigs,
                    "action_text": " | ".join(act_parts) if act_parts else "-",
                    "exe_raw": primary_exe,
                    "exe_args": primary_args,
                    "exe_resolved": resolved,
                    "signature": sig_txt,
                    "next_run": format_iso_date(row.get("NextRun")),
                    "last_run": format_iso_date(row.get("LastRun")),
                    "last_result": format_task_result(row.get("LastResult")),
                    "anomaly": "",
                    "shielded": is_critical_task(full_path),
                })
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _LOG.debug("query_all_tasks_detailed failed: %s", exc)

    if include_forensics:
        tc = scan_taskcache_tree()
        for low_tp, meta in sorted(tc.items()):
            if low_tp in seen_lower and not meta.get("missing_sd"):
                continue
            if low_tp in seen_lower:
                # Marcar anomalía si existe en Get-ScheduledTask pero le falta SD
                for t in tasks:
                    if t["full_path"].lower() == low_tp:
                        t["anomaly"] = "SD ausente (Tarrask)"
                continue
            tp = meta["path"]
            tname = tp.rsplit("\\", 1)[-1]
            tpath = tp.rsplit("\\", 1)[0] + "\\" if "\\" in tp[1:] else "\\"
            tasks.append({
                "full_path": tp,
                "task_path": tpath,
                "name": tname,
                "folder": top_folder_of(tpath),
                "state": "⚠ Oculta (sin SD)" if meta.get("missing_sd") else "⚠ Oculta (TaskCache)",
                "author": "-",
                "user_id": "-",
                "who": "Desconocido",
                "run_level": "",
                "hidden_flag": True,
                "created": "-",
                "description": f"Detectada en TaskCache\\Tree (ID={meta.get('id', '?')}) pero ausente en Get-ScheduledTask.",
                "triggers_text": "Ver XML",
                "triggers_raw": [],
                "action_text": f"TaskCache ID={meta.get('id', '?')}",
                "exe_raw": "",
                "exe_args": "",
                "exe_resolved": "",
                "signature": "N/A",
                "next_run": "-",
                "last_run": "-",
                "last_result": "-",
                "anomaly": "SD ausente (técnica Tarrask)" if meta.get("missing_sd") else "Ausente en API",
                "shielded": False,
            })
            seen_lower.add(low_tp)

        for xml_path in sorted(scan_tasks_directory(), key=str.lower):
            if xml_path.lower() in seen_lower:
                continue
            tname = xml_path.rsplit("\\", 1)[-1]
            tpath = xml_path.rsplit("\\", 1)[0] + "\\" if "\\" in xml_path[1:] else "\\"
            tasks.append({
                "full_path": xml_path,
                "task_path": tpath,
                "name": tname,
                "folder": top_folder_of(tpath),
                "state": "⚠ XML huérfano",
                "author": "-",
                "user_id": "-",
                "who": "Desconocido",
                "run_level": "",
                "hidden_flag": True,
                "created": "-",
                "description": "Archivo XML presente en C:\\Windows\\System32\\Tasks pero no listado por el Programador.",
                "triggers_text": "Ver XML",
                "triggers_raw": [],
                "action_text": xml_path,
                "exe_raw": "",
                "exe_args": "",
                "exe_resolved": "",
                "signature": "N/A",
                "next_run": "-",
                "last_run": "-",
                "last_result": "-",
                "anomaly": "XML huérfano",
                "shielded": False,
            })

    tasks.sort(key=lambda x: (x["folder"].lower(), x["name"].lower()))
    return tasks
