import logging
import os
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from disk_etw import EtwDiskMonitor, format_drives_summary
from i18n import tr
from net_etw import EtwNetworkMonitor, NetUsageStore
from panels import (
    ACCENT,
    BG,
    BORDER,
    DIM,
    ELEVATED,
    MUTED,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
)
from perf_dialogs import open_module_finder, open_process_inspector
from proc_inspect import (
    build_process_tree,
    compute_cpu_idle_and_interrupts,
    extract_exe_icon_png_b64,
    format_cpu_pct,
    get_file_version_info,
    get_system_perf_counters,
    is_app_container_pid,
    suspend_or_resume_process,
)
from shield_rules import CRITICAL_PROCESS_NAMES
from tray_icon import TrayMonitorIcon
from win_api import (
    PRIORITY_CLASSES,
    format_bytes,
    format_speed_bps,
    get_all_processes,
    get_hardware_net_bytes,
    get_process_exe_path,
    get_process_gpu_usage,
    get_process_priority,
    get_running_services_by_pid,
    get_system_processes_extended,
    get_tcp_connections_by_pid,
    load_deter_config,
    run_ps_capture,
    run_ps_elevated,
    save_deter_config,
    set_process_affinity,
    set_process_priority,
)

_LOG = logging.getLogger("nesasio")

PROTECTED_PROCS = CRITICAL_PROCESS_NAMES | {
    "explorer", "python", "pythonw",
}

_UWP_HOST_NAMES = {
    "searchhost", "startmenuexperiencehost", "runtimebroker", "textinputhost",
    "applicationframehost", "shellhost", "shellexperiencehost", "lockapp",
    "systemsettings", "widgetboard", "widgets", "widgetservice", "phoneexperiencehost",
}

_COL_DEFS = [
    ("tx", ("Red Env.", "Net Sent"), 72, "e", False),
    ("rx", ("Red Rec.", "Net Recv"), 72, "e", False),
    ("net_day", ("Red Hoy", "Net Today"), 74, "e", False),
    ("net_mon", ("Red Mes", "Net Month"), 76, "e", False),
    ("net_idle", ("Sin red", "No Net"), 74, "center", False),
    ("disk", ("Disco E/S", "Disk I/O"), 74, "e", False),
    ("disk_drv", ("Esc. disco", "Write Disk"), 76, "center", False),
    ("cnt", ("Inst.", "Cnt"), 40, "center", False),
    ("pid", ("PID", "PID"), 54, "center", False),
    ("handles", ("Handles", "Handles"), 62, "center", False),
    ("cpu", ("CPU %", "CPU %"), 58, "center", False),
    ("gpu", ("GPU %", "GPU %"), 50, "center", False),
    ("priv_mb", ("Priv. MB", "Priv. MB"), 64, "e", False),
    ("ws_mb", ("WS MB", "WS MB"), 64, "e", False),
    ("desc", ("Descripción", "Description"), 190, "w", True),
    ("company", ("Empresa", "Company"), 145, "w", False),
    ("remote", ("Destino remoto", "Remote"), 125, "w", True),
    ("state", ("Estado", "State"), 98, "center", False),
    ("exe", ("Ruta ejecutable", "Executable path"), 200, "w", True),
]

_FW_STATE_MAP = {
    (True, True): "BLOQ (Env+Rec)",
    (True, False): "BLOQ (Envío)",
    (False, True): "BLOQ (Recibir)",
}

_PTYPE_META = {
    "kernel": ("Kernel / PPL", "t_kernel"),
    "service": ("Servicio", "t_service"),
    "uwp": ("UWP / AppContainer", "t_uwp"),
    "user": ("Usuario", "t_user"),
    "suspended": ("Suspendido", "t_suspended"),
}


def _is_protected_name(name):
    low = str(name or "").lower()
    if low.endswith(".exe"):
        low = low[:-4]
    return low in PROTECTED_PROCS or low.startswith("svchost [")


def _classify_process_type(pname, pid, svcs_by_pid, suspended_pids, session=1):
    if pid in suspended_pids:
        return "suspended"
    low = str(pname or "").lower()
    if low in ("system idle process", "interrupts", "system", "secure system", "registry", "memory compression", "lsaiso", "smss", "csrss", "wininit", "services", "msmpeng", "mpdefendercoreservice", "defendersessionhelper", "nissrv", "securityhealthservice", "wudfhost", "esif_uf"):
        return "kernel"
    if low.startswith("svchost [") or low == "svchost" or low == "lsass" or (pid and pid in svcs_by_pid):
        return "service"
    if low in _UWP_HOST_NAMES or (pid > 4 and is_app_container_pid(pid)):
        return "uwp"
    if session == 0 and pid > 4:
        return "service"
    return "user"


def _row_tag(r, idx):
    if r["fw_blocked"] or r["high_load"]:
        return "high"
    if r["ptype"] == "suspended":
        return "t_suspended"
    if r["handles"] >= 1500 and not r["is_prot"]:
        return "med"
    if r["has_rule"]:
        return "rule"
    _, base_tag = _PTYPE_META.get(r["ptype"], ("Usuario", "t_user"))
    if r["state"] in ("ESTABLISHED", "UDP/QUIC") and base_tag == "t_user":
        return "net"
    return base_tag


_NET_IDLE_SUGGEST_SEC = 5 * 86400  # 5 días sin enviar ni recibir datos


def update_net_idle_tracker(tracker, proc_key, active_net_now, now_ts):
    """Actualiza el tiempo continuo (epoch) sin envío ni recepción de datos para un proceso.

    Devuelve segundos de inactividad de red desde la última vez que tuvo tráfico/conexión activa.
    """
    key = str(proc_key or "").lower()
    if not key:
        return 0.0
    if active_net_now:
        tracker[key] = float(now_ts)
        return 0.0
    first = float(tracker.setdefault(key, float(now_ts)))
    return max(0.0, float(now_ts) - first)


def format_net_idle(idle_sec, blocked=False, protected=False):
    """Formatea la columna 'Sin red' con icono ⏱ a partir de 5 días sin tráfico."""
    if blocked or protected or idle_sec < 60:
        return "-"
    days = int(idle_sec // 86400)
    if idle_sec >= _NET_IDLE_SUGGEST_SEC:
        return f"⏱ {days}d"
    if days >= 1:
        return f"{days}d"
    mins = int(idle_sec // 60)
    if mins >= 60:
        return f"{mins // 60}h"
    return f"{mins}m"


def _row_vals(r):
    return (
        format_bytes(r["tx"]), format_bytes(r["rx"]),
        format_bytes(r["net_day"]), format_bytes(r["net_mon"]),
        r.get("net_idle_lbl", "-"),
        format_bytes(r["disk"]),
        r.get("disk_drv", "-"),
        r["cnt"], r["pid"] if r["pid"] >= 0 else "-", f"{r['handles']:,}",
        format_cpu_pct(r["cpu"]), f"{r['gpu']:.1f}%",
        f"{r['priv_mb']:.1f}", f"{r['ws_mb']:.1f}",
        r["desc"], r["company"],
        r["remote"], r["state"], r["exe"],
    )


def _resolve_proc_state(fw_o, fw_i, net_st, rmeta, main_pid, is_suspended=False):
    if is_suspended:
        return "SUSPENDIDO"
    fw_lbl = _FW_STATE_MAP.get((fw_o, fw_i))
    if fw_lbl:
        return fw_lbl
    if net_st != "-":
        return net_st
    if rmeta:
        return rmeta["priority"]
    return get_process_priority(main_pid) if main_pid and main_pid > 4 else "-"


def _query_fw_rules():
    raw = run_ps_capture(
        "Get-NetFirewallRule -DisplayName 'NesasioBlock_*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName",
        timeout=6,
    )
    out_set, in_set = set(), set()
    for ln in raw.splitlines():
        nm = ln.strip()
        if nm.startswith("NesasioBlock_Out_"):
            out_set.add(nm.removeprefix("NesasioBlock_Out_").lower())
        elif nm.startswith("NesasioBlock_In_"):
            in_set.add(nm.removeprefix("NesasioBlock_In_").lower())
        elif nm.startswith("NesasioBlock_"):
            out_set.add(nm.removeprefix("NesasioBlock_").lower())
    return out_set, in_set


def _build_fw_command(pname, exe, direction, block):
    base = pname.split(" [", 1)[0]
    if direction == "both":
        ps = (
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_Out_{base}' -ErrorAction SilentlyContinue; "
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_In_{base}' -ErrorAction SilentlyContinue; "
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{base}' -ErrorAction SilentlyContinue; "
            f"Write-Output '[OK] Bloqueos Firewall eliminados para: {base}'"
        )
        return ps, f"Restaurando red completa para {base}", None
    is_out = direction == "out"
    rule = f"NesasioBlock_{'Out' if is_out else 'In'}_{base}"
    fw_dir = "Outbound" if is_out else "Inbound"
    verb_es = "enviar datos" if is_out else "recibir datos"
    if block:
        if not exe or exe == "-" or not os.path.exists(exe):
            return None, "", f"No se pudo obtener la ruta ejecutable de '{base}' (ejecuta Nesasio como Administrador)."
        ps = (
            f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
            f"New-NetFirewallRule -DisplayName '{rule}' -Direction {fw_dir} -Program '{exe.replace(chr(39), chr(39)*2)}' -Action Block -Profile Any | Out-Null; "
            f"Write-Output '[OK] Prohibido {verb_es}: {base}'"
        )
        return ps, f"Prohibiendo {verb_es} a {base}", None
    legacy = f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{base}' -ErrorAction SilentlyContinue; " if is_out else ""
    ps = f"{legacy}Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; Write-Output '[OK] Permitido {verb_es}: {base}'"
    return ps, f"Permitiendo {verb_es} a {base}", None


def _expand_svchost_procs(raw_procs, svcs_by_pid):
    procs = {}
    for pname, pids in raw_procs.items():
        if pname != "svchost":
            procs[pname] = pids
            continue
        for spid in pids:
            s_list = svcs_by_pid.get(spid)
            if s_list:
                extra = f" +{len(s_list) - 3}" if len(s_list) > 3 else ""
                lbl = f"svchost [{', '.join(s_list[:3])}{extra}]"
            else:
                lbl = f"svchost [PID {spid}]"
            procs[lbl] = [spid]
    return procs


def _apply_saved_cpu_rules(cfg, procs):
    for rname, rmeta in list(cfg.get("cpu_rules", {}).items()):
        for pid in procs.get(rname, []):
            if rmeta.get("priority"):
                set_process_priority(pid, rmeta["priority"])
            if rmeta.get("affinity"):
                set_process_affinity(pid, rmeta["affinity"])


def _resolve_exe_path(main_pid, pname, state):
    if main_pid is None or main_pid < 0:
        return "-"
    if main_pid == 0:
        return "(Sistema / Kernel)"
    if main_pid not in state["exe_cache"]:
        ep = get_process_exe_path(main_pid)
        if not ep:
            if pname.startswith("svchost ["):
                ep = r"C:\Windows\System32\svchost.exe"
            elif _is_protected_name(pname):
                ep = "(Kernel / Servicio protegido Windows)"
            else:
                ep = "-"
        state["exe_cache"][main_pid] = ep
    return state["exe_cache"].get(main_pid, "-")


def _pick_main_pid_and_remote(pids, tcp_map):
    main_pid = pids[0] if pids else 0
    remote, net_st = "-", "-"
    for pid in pids:
        if pid not in tcp_map:
            continue
        r_ep, r_st = tcp_map[pid]
        if r_st == "ESTABLISHED" or net_st == "-":
            main_pid, remote, net_st = pid, r_ep, r_st
            if r_st == "ESTABLISHED":
                break
    return main_pid, remote, net_st


def _compute_all_metrics(procs, pid_net, pid_stats, pid_meta, state, net_store, now, cpu_count, my_pid):
    new_pct, new_tx, new_rx, new_disk = {}, {}, {}, {}
    h_by_proc, priv_by_proc, ws_by_proc = {}, {}, {}
    pid_cpu = {}
    tot_disk_rd, tot_disk_wr = 0, 0
    alive_pids = set()
    for pid, meta in pid_meta.items():
        alive_pids.add(pid)
        ct = meta["cpu_sec"]
        prev = state["prev_cpu"].get(pid)
        state["prev_cpu"][pid] = (ct, now)
        if prev and (now - prev[1]) > 0.2 and pid != my_pid:
            pct = ((ct - prev[0]) / ((now - prev[1]) * cpu_count)) * 100.0
            pid_cpu[pid] = max(0.0, min(100.0, pct))
        else:
            pid_cpu[pid] = 0.0

    for pname, pids in procs.items():
        p_sum, tx_sum, rx_sum, io_sum, h_sum, priv_sum, ws_sum = 0.0, 0, 0, 0, 0, 0.0, 0.0
        for pid in pids:
            net_b = pid_net.get(pid)
            if net_b:
                tx_sum += net_b[0]
                rx_sum += net_b[1]
                p_tx, p_rx = state["prev_pid_net"].get(pid, (0, 0))
                d_tx, d_rx = max(0, net_b[0] - p_tx), max(0, net_b[1] - p_rx)
                if d_tx or d_rx:
                    net_store.add_tx_rx(pname, d_tx, d_rx)
                    state["prev_pid_net"][pid] = (net_b[0], net_b[1])
            st_info = pid_stats.get(pid)
            if st_info is None:
                continue
            h_c, priv_c, _ct, rd_c, wr_c = st_info
            ws_c = pid_meta.get(pid, {}).get("ws_mb", priv_c)
            h_sum += h_c
            priv_sum += priv_c
            ws_sum += ws_c
            io_sum += rd_c + wr_c
            tot_disk_rd += rd_c
            tot_disk_wr += wr_c
            p_sum += pid_cpu.get(pid, 0.0)
        h_by_proc[pname] = h_sum
        priv_by_proc[pname] = round(priv_sum, 1)
        ws_by_proc[pname] = round(ws_sum, 1)
        new_pct[pname] = round(min(100.0, p_sum), 3)
        new_tx[pname] = tx_sum
        new_rx[pname] = rx_sum
        new_disk[pname] = max(0, io_sum - (tx_sum + rx_sum))

    cur_perf = get_system_perf_counters()
    idle_pct, intr_dpc_pct = compute_cpu_idle_and_interrupts(state["prev_sys_perf"], cur_perf)
    state["prev_sys_perf"] = cur_perf

    return {
        "pct": new_pct, "pid_cpu": pid_cpu,
        "tx": new_tx, "rx": new_rx, "disk": new_disk,
        "handles": h_by_proc, "priv_mb": priv_by_proc, "ws_mb": ws_by_proc,
        "tot_rd": tot_disk_rd, "tot_wr": tot_disk_wr, "alive": alive_pids,
        "idle_pct": idle_pct, "intr_dpc_pct": intr_dpc_pct,
    }


def _queue_icon_extract(exe_path, state):
    if not exe_path or exe_path.startswith("(") or exe_path == "-":
        return
    low = exe_path.lower()
    if low in state["tk_icons"] or low in state["icon_b64_ready"] or low in state["icon_pending"]:
        return
    state["icon_pending"].add(low)
    state["icon_queue"].append(exe_path)


def _make_special_row(iid, name, cpu_val, desc, company, exe_lbl="(Sistema / Kernel)"):
    return {
        "iid": iid, "proc": name, "tx": 0, "rx": 0, "net_day": 0, "net_mon": 0,
        "net_idle": 0.0, "net_idle_lbl": "-", "disk": 0, "disk_drv": "-", "disk_drv_detail": "",
        "cnt": 1, "pid": -1 if iid == "interrupts" else 0, "ppid": 4 if iid == "interrupts" else 0,
        "handles": 0, "threads": 0, "cpu": cpu_val, "gpu": 0.0, "priv_mb": 0.0, "ws_mb": 0.0,
        "desc": desc, "company": company, "remote": "-", "state": "Kernel",
        "exe": exe_lbl, "has_rule": False, "is_prot": True, "fw_blocked": False,
        "high_load": False, "ptype": "kernel", "ptype_label": "Kernel / PPL",
    }


def _build_display_rows(procs, pid_meta, pid_net, pid_disk_drives, metrics, tcp_map, svcs_by_pid, state, cfg, net_store):
    gpu_map = state["gpu_by_pid"]
    now_wall = time.time()
    idle_tracker = state["net_idle_since"]
    grouped_rows = []
    for pname, pids in procs.items():
        h_cnt = metrics["handles"].get(pname, 0)
        main_pid, remote, net_st = _pick_main_pid_and_remote(pids, tcp_map)
        exe_path = _resolve_exe_path(main_pid, pname, state)
        _queue_icon_extract(exe_path, state)
        cpu_v = metrics["idle_pct"] if pname == "system idle process" else metrics["pct"].get(pname, 0.0)
        gpu_v = round(min(100.0, sum(gpu_map.get(pid, 0.0) for pid in pids)), 1)
        rmeta = cfg.get("cpu_rules", {}).get(pname)
        is_prot = _is_protected_name(pname)
        pl = pname.lower()
        fw_o, fw_i = pl in state["fw_out"], pl in state["fw_in"]
        is_susp = bool(pids and all(p in state["suspended_pids"] for p in pids))
        sess = pid_meta.get(main_pid, {}).get("session", 1)
        ptype = _classify_process_type(pname, main_pid, svcs_by_pid, state["suspended_pids"], session=sess)
        ptype_lbl = _PTYPE_META.get(ptype, ("Usuario", "t_user"))[0]
        st_show = _resolve_proc_state(fw_o, fw_i, net_st, rmeta, main_pid, is_suspended=is_susp)
        d_day, d_mon = net_store.get_totals(pname)
        tx_v = metrics["tx"].get(pname, 0)
        rx_v = metrics["rx"].get(pname, 0)
        has_net_act = (tx_v > 0 or rx_v > 0 or net_st == "ESTABLISHED")
        idle_sec = update_net_idle_tracker(idle_tracker, pl, has_net_act, now_wall)
        idle_lbl = format_net_idle(idle_sec, blocked=(fw_o or fw_i), protected=is_prot)
        merged_drives = {}
        for pid in pids:
            for drv, bts in pid_disk_drives.get(pid, {}).items():
                merged_drives[drv] = merged_drives.get(drv, 0) + bts
        drv_lbl, drv_det = format_drives_summary(merged_drives)
        desc, company = get_file_version_info(exe_path, pname=pname)
        grouped_rows.append({
            "iid": pname, "proc": pname,
            "tx": tx_v, "rx": rx_v,
            "net_day": d_day, "net_mon": d_mon,
            "net_idle": idle_sec, "net_idle_lbl": idle_lbl,
            "disk": metrics["disk"].get(pname, 0),
            "disk_drv": drv_lbl, "disk_drv_detail": drv_det,
            "cnt": len(pids), "pid": main_pid, "ppid": pid_meta.get(main_pid, {}).get("ppid", 0),
            "threads": sum(pid_meta.get(p, {}).get("threads", 0) for p in pids),
            "handles": h_cnt, "cpu": cpu_v, "gpu": gpu_v,
            "priv_mb": metrics["priv_mb"].get(pname, 0.0), "ws_mb": metrics["ws_mb"].get(pname, 0.0),
            "desc": desc, "company": company,
            "remote": remote, "state": st_show, "exe": exe_path,
            "has_rule": bool(rmeta), "is_prot": is_prot, "fw_blocked": fw_o or fw_i,
            "high_load": (h_cnt >= 2000 or cpu_v >= 50.0 or gpu_v >= 50.0) and not is_prot,
            "ptype": ptype, "ptype_label": ptype_lbl,
        })

    # Fila dedicada de Interrupts & DPCs (igual que Process Explorer)
    grouped_rows.append(_make_special_row(
        "interrupts", "Interrupts", metrics["intr_dpc_pct"],
        "Hardware Interrupts and DPCs", "Sistema Windows (Kernel)",
    ))

    # Construir filas por PID para la vista en árbol Padre -> Hijo
    pid_rows = {}
    for pid, meta in pid_meta.items():
        base = meta["name"]
        s_list = svcs_by_pid.get(pid)
        if base.lower() == "svchost" and s_list:
            extra = f" +{len(s_list) - 2}" if len(s_list) > 2 else ""
            disp = f"svchost [{', '.join(s_list[:2])}{extra}]"
        else:
            disp = meta.get("raw_name") or base
        exe_path = _resolve_exe_path(pid, base, state)
        _queue_icon_extract(exe_path, state)
        remote, net_st = tcp_map.get(pid, ("-", "-"))
        net_b = pid_net.get(pid, (0, 0))
        d_day, d_mon = net_store.get_totals(base.lower())
        rmeta = cfg.get("cpu_rules", {}).get(base.lower())
        is_prot = _is_protected_name(base)
        fw_o, fw_i = base.lower() in state["fw_out"], base.lower() in state["fw_in"]
        is_susp = pid in state["suspended_pids"]
        ptype = _classify_process_type(base, pid, svcs_by_pid, state["suspended_pids"], session=meta.get("session", 1))
        ptype_lbl = _PTYPE_META.get(ptype, ("Usuario", "t_user"))[0]
        cpu_v = metrics["idle_pct"] if pid == 0 else metrics["pid_cpu"].get(pid, 0.0)
        gpu_v = round(min(100.0, gpu_map.get(pid, 0.0)), 1)
        desc, company = get_file_version_info(exe_path, pname=base)
        st_show = _resolve_proc_state(fw_o, fw_i, net_st, rmeta, pid, is_suspended=is_susp)
        t_idle = float(idle_tracker.get(base.lower(), now_wall))
        p_idle_sec = 0.0 if (net_b[0] > 0 or net_b[1] > 0 or net_st == "ESTABLISHED") else max(0.0, now_wall - t_idle)
        p_drv_lbl, p_drv_det = format_drives_summary(pid_disk_drives.get(pid, {}))
        pid_rows[pid] = {
            "iid": f"pid:{pid}", "proc": disp, "base_name": base,
            "tx": net_b[0], "rx": net_b[1], "net_day": d_day, "net_mon": d_mon,
            "net_idle": p_idle_sec, "net_idle_lbl": format_net_idle(p_idle_sec, blocked=(fw_o or fw_i), protected=is_prot),
            "disk": max(0, (meta["rd_bytes"] + meta["wr_bytes"]) - (net_b[0] + net_b[1])),
            "disk_drv": p_drv_lbl, "disk_drv_detail": p_drv_det,
            "cnt": 1, "pid": pid, "ppid": meta.get("ppid", 0),
            "threads": meta.get("threads", 0), "handles": meta["handles"],
            "cpu": cpu_v, "gpu": gpu_v,
            "priv_mb": round(meta["priv_mb"], 1), "ws_mb": round(meta["ws_mb"], 1),
            "desc": desc, "company": company,
            "remote": remote, "state": st_show, "exe": exe_path,
            "has_rule": bool(rmeta), "is_prot": is_prot, "fw_blocked": fw_o or fw_i,
            "high_load": (meta["handles"] >= 2000 or cpu_v >= 50.0 or gpu_v >= 50.0) and not is_prot,
            "ptype": ptype, "ptype_label": ptype_lbl,
        }
    return grouped_rows, pid_rows


def _flush_ready_icons(state):
    ready = state["icon_b64_ready"]
    if not ready:
        return
    for low_path in list(ready.keys()):
        b64 = ready.pop(low_path, "")
        if not b64:
            state["tk_icons"][low_path] = ""
            continue
        try:
            state["tk_icons"][low_path] = tk.PhotoImage(data=b64)
        except tk.TclError:
            state["tk_icons"][low_path] = ""


def _icon_for_row(r, state):
    ep = str(r.get("exe") or "").lower()
    if not ep or ep.startswith("(") or ep == "-":
        return ""
    return state["tk_icons"].get(ep, "")


def _update_tray_stats(tray, state, net_store, metrics, now):
    dt_net = max(0.5, now - state["last_net_tick"])
    state["last_net_tick"] = now
    hw_out, hw_in = get_hardware_net_bytes()
    p_hw_out, p_hw_in = state["prev_hw_net"]
    state["prev_hw_net"] = (hw_out, hw_in)
    hw_d_out = max(0, hw_out - p_hw_out) if p_hw_out else 0
    hw_d_in = max(0, hw_in - p_hw_in) if p_hw_in else 0
    cur_bps = (hw_d_out + hw_d_in) / dt_net
    state["max_net_bps"] = max(state["max_net_bps"], cur_bps)
    day_tx, day_rx = net_store.get_today_tx_rx()
    disk_wr_clean = max(0, metrics["tot_wr"] - sum(metrics["tx"].values()))
    disk_rd_clean = max(0, metrics["tot_rd"] - sum(metrics["rx"].values()))
    tray.update_tooltip(
        f"Vel Máx: {format_speed_bps(state['max_net_bps'])}\n"
        f"Vel Act: {format_speed_bps(cur_bps)}\n"
        f"Red Env: {format_bytes(day_tx)} | Rec: {format_bytes(day_rx)}\n"
        f"Disco Esc: {format_bytes(disk_wr_clean)} | Lec: {format_bytes(disk_rd_clean)}"
    )


def _row_matches_tokens(r, toks):
    if not toks:
        return True
    hay = f"{r['proc']} {r['pid']} {r.get('disk_drv', '')} {r['desc']} {r['company']} {r['remote']} {r['state']} {r['exe']}".lower().replace("_", " ").replace("-", " ")
    return all(t in hay for t in toks)


def _render_tree_mode(tv, state, toks):
    pid_rows = state["last_pid_rows"]
    pid_meta = state["last_pid_meta"]
    roots, children = build_process_tree(pid_meta)
    row_map = {}

    intr_row = _make_special_row(
        "pid:interrupts", "Interrupts", state["last_intr_pct"],
        "Hardware Interrupts and DPCs", "Sistema Windows (Kernel)",
    )
    row_map["pid:interrupts"] = intr_row

    # Determinar qué nodos son visibles si hay filtro de búsqueda
    visible_pids = set()
    if not toks:
        visible_pids = set(pid_rows.keys())
    else:
        for pid, r in pid_rows.items():
            if _row_matches_tokens(r, toks):
                visible_pids.add(pid)
                cur = pid
                seen = set()
                while cur in pid_meta and cur not in seen:
                    seen.add(cur)
                    pp = pid_meta[cur].get("ppid", 0)
                    if pp in pid_rows and pp != cur:
                        visible_pids.add(pp)
                        cur = pp
                    else:
                        break

    sel = tv.selection()
    open_state = {iid: tv.item(iid, "open") for iid in tv.get_children("")}
    tv.delete(*tv.get_children())

    def _insert_node(parent_iid, pid, idx):
        r = pid_rows.get(pid)
        if not r or pid not in visible_pids:
            return
        iid = r["iid"]
        row_map[iid] = r
        is_open = True if (toks or idx < 8 or open_state.get(iid, True)) else False
        tv.insert(parent_iid, "end", iid=iid, text=r["proc"], image=_icon_for_row(r, state), values=_row_vals(r), tags=(_row_tag(r, idx),), open=is_open)
        if pid == 4 and (not toks or _row_matches_tokens(intr_row, toks)):
            tv.insert(iid, "end", iid="pid:interrupts", text="Interrupts", image="", values=_row_vals(intr_row), tags=("t_kernel",))
        for c_idx, cpid in enumerate(children.get(pid, [])):
            _insert_node(iid, cpid, c_idx)

    for idx, rpid in enumerate(roots):
        _insert_node("", rpid, idx)

    state["row_map"] = row_map
    keep = [k for k in sel if tv.exists(k)]
    if keep:
        tv.selection_set(keep)


def _render_perf_rows(tv, parent, rows, state, search_var, resort=False):
    if state["closing"] or not parent.winfo_exists():
        return
    _flush_ready_icons(state)
    q = search_var.get().strip().lower().replace("_", " ").replace("-", " ")
    toks = q.split() if q else []

    if state["view_mode"] == "tree":
        _render_tree_mode(tv, state, toks)
        return

    filtered = [r for r in rows if _row_matches_tokens(r, toks)]
    by_name = {r["iid"]: r for r in filtered}
    state["row_map"] = by_name

    if resort or not state["initialized"] or state["mode_changed"]:
        state["initialized"] = bool(filtered)
        state["mode_changed"] = False
        col = state["sort_col"]
        filtered.sort(key=lambda r, c=col: r.get(c, r["proc"]), reverse=state["sort_desc"])
        sel = tv.selection()
        tv.delete(*tv.get_children())
        for idx, r in enumerate(filtered):
            tv.insert("", "end", iid=r["iid"], text=r["proc"], image=_icon_for_row(r, state), values=_row_vals(r), tags=(_row_tag(r, idx),))
        if sel and tv.exists(sel[0]):
            tv.selection_set(sel[0])
        return

    existing = list(tv.get_children())
    existing_set = set(existing)
    for iid in existing:
        if iid not in by_name:
            tv.delete(iid)
    cur_children = list(tv.get_children())
    for idx, iid in enumerate(cur_children):
        r = by_name[iid]
        tv.item(iid, text=r["proc"], image=_icon_for_row(r, state), values=_row_vals(r), tags=(_row_tag(r, idx),))
    next_idx = len(cur_children)
    for r in filtered:
        if r["iid"] not in existing_set:
            tv.insert("", "end", iid=r["iid"], text=r["proc"], image=_icon_for_row(r, state), values=_row_vals(r), tags=(_row_tag(r, next_idx),))
            next_idx += 1


def _build_legend_strip(parent):
    leg = tk.Frame(parent, bg=BG, padx=14, pady=2)
    leg.pack(fill="x", pady=(0, 3))
    tk.Label(leg, text=tr("Tipos:", "Types:"), bg=BG, fg=DIM, font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 8))
    for lbl, color in [
        (tr("Servicio", "Service"), "#FDA4AF"),
        (tr("Usuario", "User"), "#C4B5FD"),
        ("UWP / AppContainer", "#67E8F9"),
        ("Kernel / PPL", "#FCA5A5"),
        (tr("Suspendido", "Suspended"), "#6B7280"),
        (tr("Alto / Firewall", "High / Firewall"), "#F87171"),
    ]:
        tk.Label(leg, text="■", bg=BG, fg=color, font=("Segoe UI", 8)).pack(side="left", padx=(0, 2))
        tk.Label(leg, text=lbl, bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(0, 10))
    tk.Label(leg, text=tr("Doble clic: Inspector completo", "Double-click: Full Inspector"), bg=BG, fg=DIM, font=("Segoe UI", 8)).pack(side="right")


def _build_perf_tree(parent, on_sort):
    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 8))
    cols = tuple(c[0] for c in _COL_DEFS)
    tv = ttk.Treeview(wrap, columns=cols, show="tree headings", style="Dark.Treeview", selectmode="extended")
    tv.heading("#0", text=tr("Proceso", "Process"), command=lambda: on_sort("proc"))
    tv.column("#0", width=220, anchor="w", minwidth=140, stretch=True)
    for cid, h, w, anc, st in _COL_DEFS:
        tv.heading(cid, text=tr(h[0], h[1]), command=lambda c=cid: on_sort(c))
        tv.column(cid, width=w, anchor=anc, minwidth=44, stretch=st)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    hsb = ttk.Scrollbar(wrap, orient="horizontal", command=tv.xview)
    tv.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tv.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    wrap.rowconfigure(0, weight=1)
    wrap.columnconfigure(0, weight=1)
    for tag, bg, fg in [
        ("t_service", "#221519", "#FDA4AF"),
        ("t_user", "#171626", "#C4B5FD"),
        ("t_uwp", "#102128", "#67E8F9"),
        ("t_kernel", "#241215", "#FCA5A5"),
        ("t_suspended", "#15171C", "#6B7280"),
        ("high", "#2C1115", "#F87171"),
        ("med", "#241D12", WARN),
        ("net", "#142029", TEXT),
        ("rule", "#142033", TEXT),
        ("e", BG, MUTED), ("o", ZEBRA_ALT, MUTED),
    ]:
        tv.tag_configure(tag, background=bg, foreground=fg)
    return tv


def _build_perf_toolbar(bar, state, tv, cfg, base_dir, root, status_bar, cpu_count, search_var, etw_ok, kill_fn, toggle_view_fn, open_finder_fn):
    prio_var = tk.StringVar(value="Normal")
    aff_presets = {
        "Todos los núcleos": (1 << cpu_count) - 1,
        "Primera mitad": (1 << max(1, cpu_count // 2)) - 1,
        "Segunda mitad": ((1 << cpu_count) - 1) ^ ((1 << max(1, cpu_count // 2)) - 1) or 1,
        "Núcleos pares": sum(1 << i for i in range(0, cpu_count, 2)),
    }
    aff_var = tk.StringVar(value="Todos los núcleos")

    def toggle_pause():
        state["paused"] = not state["paused"]
        btn_pause.config(text=tr("Reanudar", "Resume") if state["paused"] else tr("Pausar", "Pause"))

    def restart_explorer():
        status_bar.start(tr("Reiniciando explorer.exe", "Restarting explorer.exe"))
        ps = "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }; Write-Output '[OK] Explorer reiniciado'"
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, tr("Explorer reiniciado · Identificadores liberados", "Explorer restarted · Handles released"))))

    def apply_cpu_rule(save_persistent):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            messagebox.showinfo(tr("Sin selección", "No selection"), tr("Selecciona un proceso de la lista.", "Select a process from the list."))
            return
        r = state["row_map"][sel[0]]
        pname = r.get("base_name", r["proc"]).lower()
        if _is_protected_name(pname):
            messagebox.showwarning(tr("Proceso protegido", "Protected process"), tr(f"'{pname}' es un proceso crítico del sistema.", f"'{pname}' is a critical system process."))
            return
        prio, aff_lbl = prio_var.get(), aff_var.get()
        mask = aff_presets.get(aff_lbl, (1 << cpu_count) - 1)
        pids = [r["pid"]] if state["view_mode"] == "tree" and r["pid"] > 4 else get_all_processes().get(pname, [])
        ok_cnt = sum(1 for pid in pids if set_process_priority(pid, prio) or set_process_affinity(pid, mask))
        if save_persistent:
            cfg["cpu_rules"][pname] = {"priority": prio, "affinity": mask, "affinity_label": aff_lbl}
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, tr(f"Regla guardada: {pname} -> {prio} / {aff_lbl}", f"Rule saved: {pname} -> {prio} / {aff_lbl}"))
        else:
            status_bar.finish(
                ok_cnt > 0,
                tr(f"Aplicado a {pname} ({ok_cnt} instancia(s))", f"Applied to {pname} ({ok_cnt} instance(s))")
                if ok_cnt
                else tr(f"No se pudo modificar {pname} (requiere Admin)", f"Could not modify {pname} (requires Admin)"),
            )

    def remove_cpu_rule():
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        key = r.get("base_name", r["proc"]).lower()
        if key in cfg["cpu_rules"]:
            del cfg["cpu_rules"][key]
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, tr(f"Regla eliminada para {key}", f"Rule removed for {key}"))

    btn_view = make_btn(bar, tr("Vista: Agrupado", "View: Grouped"), toggle_view_fn, "primary", 9, 4, 9)
    btn_view.pack(side="left", padx=(0, 4))
    state["btn_view"] = btn_view
    make_btn(bar, tr("Buscar DLL", "Find DLL"), open_finder_fn, "neutral", 8, 4, 9).pack(side="left", padx=(0, 4))
    btn_pause = make_btn(bar, tr("Pausar", "Pause"), toggle_pause, "neutral", 8, 4, 9)
    btn_pause.pack(side="left", padx=(0, 4))
    make_btn(bar, "Explorer", restart_explorer, "neutral", 8, 4, 9).pack(side="left", padx=(0, 6))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    ttk.Combobox(bar, textvariable=prio_var, state="readonly", width=10, style="Dark.TCombobox", values=list(PRIORITY_CLASSES.keys())).pack(side="left", padx=(4, 4))
    ttk.Combobox(bar, textvariable=aff_var, state="readonly", width=14, style="Dark.TCombobox", values=list(aff_presets.keys())).pack(side="left", padx=(0, 4))
    make_btn(bar, tr("Aplicar", "Apply"), lambda: apply_cpu_rule(False), "neutral", 7, 4, 9).pack(side="left", padx=(0, 3))
    make_btn(bar, tr("Guardar", "Save"), lambda: apply_cpu_rule(True), "neutral", 7, 4, 9).pack(side="left", padx=(0, 3))
    make_btn(bar, tr("Quitar", "Remove"), remove_cpu_rule, "neutral", 7, 4, 9).pack(side="left", padx=(0, 6))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    tk.Label(bar, text=tr("Buscar", "Search"), bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(4, 4))
    tk.Entry(bar, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=16, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=3)
    def block_selected_net():
        sel = tv.selection()
        rows = [state["row_map"][iid] for iid in sel if iid in state["row_map"]]
        if not rows:
            messagebox.showinfo(tr("Sin selección", "No selection"), tr("Selecciona uno o varios procesos de la lista.", "Select one or more processes from the list."))
            return
        targets, skipped = [], []
        seen = set()
        for r in rows:
            pname = r.get("base_name", r["proc"])
            low = pname.split(" [", 1)[0].lower()
            if low in seen:
                continue
            seen.add(low)
            if _is_protected_name(low):
                skipped.append(pname)
                continue
            targets.append((pname, r.get("exe", "")))
        if not targets:
            messagebox.showwarning(tr("Proceso protegido", "Protected process"), tr("No se puede bloquear red en procesos críticos del sistema.", "Cannot block network on critical system processes."))
            return
        cmds, ok_names = [], []
        for pname, exe in targets:
            ps_o, _, err_o = _build_fw_command(pname, exe, "out", True)
            ps_i, _, err_i = _build_fw_command(pname, exe, "in", True)
            if not err_o and not err_i:
                cmds.extend((ps_o, ps_i))
                ok_names.append(pname)
        if not cmds:
            messagebox.showwarning(tr("Ruta no disponible", "Path unavailable"), tr("No se pudo obtener la ruta ejecutable de los procesos seleccionados.", "Could not resolve executable paths for selected processes."))
            return
        preview = ", ".join(ok_names[:8]) + ("..." if len(ok_names) > 8 else "")
        skip_note = tr(f"\n({len(skipped)} protegido(s) omitidos)", f"\n({len(skipped)} protected skipped)") if skipped else ""
        if not messagebox.askyesno(
            tr("Bloquear envío y recepción", "Block Outbound + Inbound"),
            tr(f"¿Bloquear envío y recepción en Firewall para {len(ok_names)} proceso(s)?\n{preview}{skip_note}", f"Block outbound and inbound Firewall traffic for {len(ok_names)} process(es)?\n{preview}{skip_note}"),
        ):
            return
        title = tr(f"Bloqueando red (Env+Rec) en {len(ok_names)} proceso(s)", f"Blocking net (Out+In) for {len(ok_names)} process(es)")
        status_bar.start(title)

        def _after(ok, _l):
            state["fw_out"], state["fw_in"] = _query_fw_rules()
            root.after(0, lambda: status_bar.finish(ok, tr(f"Red bloqueada (Env+Rec): {len(ok_names)} proceso(s)", f"Net blocked (Out+In): {len(ok_names)} process(es)") if ok else tr("Error al bloquear red", "Error blocking network")))

        run_ps_elevated("\n".join(cmds), visible=False, cwd=base_dir, on_done=_after)

    def open_disk_acl():
        from disk_acl_guard import open_disk_acl_dialog
        sel = tv.selection()
        init_p = state["row_map"][sel[0]].get("exe", "") if (sel and sel[0] in state["row_map"]) else ""
        open_disk_acl_dialog(root, base_dir, status_bar, initial_path=init_p)

    make_btn(bar, tr("Cerrar proceso", "End process"), kill_fn, "danger", 9, 4, 9).pack(side="right")
    make_btn(bar, tr("Bloquear red (Env+Rec)", "Block Net (Out+In)"), block_selected_net, "neutral", 9, 4, 9).pack(side="right", padx=(0, 6))
    make_btn(bar, tr("Bloq. disco (ACL)", "Disk Lock (ACL)"), open_disk_acl, "neutral", 9, 4, 9).pack(side="right", padx=(0, 6))
    if not etw_ok:
        tk.Label(bar, text=tr("Red TCP: Admin", "TCP Net: Admin"), bg="#241D12", fg=WARN, font=("Segoe UI", 8, "bold"), padx=6, pady=3).pack(side="right", padx=(0, 6))


def _bind_perf_context_menu(tv, root, state, base_dir, status_bar, kill_fn):
    def inspect_selected(_ev=None):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        open_process_inspector(root, r, svcs_by_pid=state["svcs_by_pid"], icon_img=_icon_for_row(r, state) or None)

    def suspend_toggle(suspend=True):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        name = r.get("base_name", r["proc"])
        if _is_protected_name(name):
            messagebox.showwarning(tr("Proceso protegido", "Protected process"), tr(f"'{name}' es crítico del sistema y no se puede suspender.", f"'{name}' is a critical system process and cannot be suspended."))
            return
        pid = int(r.get("pid") or 0)
        if pid <= 4:
            return
        if suspend_or_resume_process(pid, suspend=suspend):
            if suspend:
                state["suspended_pids"].add(pid)
                status_bar.finish(True, tr(f"Suspendido: {name} (PID {pid})", f"Suspended: {name} (PID {pid})"))
            else:
                state["suspended_pids"].discard(pid)
                status_bar.finish(True, tr(f"Reanudado: {name} (PID {pid})", f"Resumed: {name} (PID {pid})"))
        else:
            status_bar.finish(
                False,
                tr(
                    f"No se pudo {'suspender' if suspend else 'reanudar'} {name} (requiere Admin)",
                    f"Could not {'suspend' if suspend else 'resume'} {name} (requires Admin)",
                ),
            )

    def firewall_toggle(direction, block=True):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        pname = r.get("base_name", r["proc"])
        ps, title, err = _build_fw_command(pname, r["exe"], direction, block)
        if err:
            messagebox.showwarning(tr("Ruta no disponible", "Path unavailable"), err)
            return
        status_bar.start(title)

        def _after(ok, _l):
            state["fw_out"], state["fw_in"] = _query_fw_rules()
            root.after(0, lambda: status_bar.finish(ok, title + (" · OK" if ok else " · Error")))

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_after)

    def on_right_click(ev):
        rid = tv.identify_row(ev.y)
        if not rid or rid not in state["row_map"]:
            return
        tv.selection_set(rid)
        r = state["row_map"][rid]
        pl = r.get("base_name", r["proc"]).lower()
        pid = int(r.get("pid") or 0)
        is_susp = pid in state["suspended_pids"]
        out_blk, in_blk = pl in state["fw_out"], pl in state["fw_in"]
        m = tk.Menu(root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        m.add_command(label=tr("Inspeccionar proceso…", "Inspect process…"), command=inspect_selected)
        if pid > 4 and not _is_protected_name(pl):
            m.add_command(
                label=tr("Reanudar proceso", "Resume process") if is_susp else tr("Suspender proceso", "Suspend process"),
                command=lambda: suspend_toggle(suspend=not is_susp),
            )
        m.add_separator()
        m.add_command(
            label=tr("Permitir enviar datos (Quitar bloqueo)", "Allow outbound (Remove block)") if out_blk else tr("Prohibir enviar datos (Firewall)", "Block outbound (Firewall)"),
            command=lambda: firewall_toggle("out", not out_blk),
        )
        m.add_command(
            label=tr("Permitir recibir datos (Quitar bloqueo)", "Allow inbound (Remove block)") if in_blk else tr("Prohibir recibir datos (Firewall)", "Block inbound (Firewall)"),
            command=lambda: firewall_toggle("in", not in_blk),
        )
        if out_blk or in_blk:
            m.add_command(label=tr("Quitar todos los bloqueos Firewall", "Remove all Firewall blocks"), command=lambda: firewall_toggle("both", False))
        m.add_separator()
        m.add_command(label=tr("Cerrar proceso", "End process"), command=kill_fn)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    tv.bind("<Button-3>", on_right_click)
    tv.bind("<Double-1>", inspect_selected)

    tip_state = {"win": None, "iid": None}

    def _hide_tip(_e=None):
        if tip_state["win"] is not None:
            try:
                tip_state["win"].destroy()
            except tk.TclError:
                pass
            tip_state["win"] = None
            tip_state["iid"] = None

    def _on_motion(ev):
        rid = tv.identify_row(ev.y)
        r = state["row_map"].get(rid) if rid else None
        if not r:
            _hide_tip()
            return
        idle_s = r.get("net_idle", 0.0)
        show_idle = (not r.get("fw_blocked") and not r.get("is_prot") and idle_s >= _NET_IDLE_SUGGEST_SEC)
        drv_det = r.get("disk_drv_detail", "")
        if not show_idle and not drv_det:
            _hide_tip()
            return
        if tip_state["iid"] == rid and tip_state["win"] is not None:
            return
        _hide_tip()
        parts = []
        if drv_det:
            parts.append(tr(f"💾 Escritura por disco ({r['proc']}): {drv_det}", f"💾 Writes by drive ({r['proc']}): {drv_det}"))
        if show_idle:
            days = int(idle_s // 86400)
            parts.append(tr(
                f"⏱ {r['proc']}: sin datos enviados ni recibidos durante {days} día(s).\n"
                "Sugerencia: valorar bloquear envío y recepción de datos en Firewall si no usas funciones online.\n"
                "(Observación local — comprueba impacto; no es garantía.)",
                f"⏱ {r['proc']}: no data sent or received for {days} day(s).\n"
                "Tip: consider blocking outbound and inbound traffic in Firewall if unused.\n"
                "(Local observation — verify impact; not a guarantee.)",
            ))
        msg = "\n\n".join(parts)
        tw = tk.Toplevel(root)
        tip_state["win"] = tw
        tip_state["iid"] = rid
        tw.wm_overrideredirect(True)
        tw.configure(bg=ELEVATED)
        tw.wm_geometry(f"+{ev.x_root + 14}+{ev.y_root + 14}")
        try:
            tk.Label(
                tw, text=msg, bg=ELEVATED, fg=WARN if show_idle else TEXT, relief="solid", borderwidth=1,
                highlightbackground=BORDER, font=("Segoe UI", 8), padx=8, pady=5, justify="left",
            ).pack()
        except tk.TclError:
            _hide_tip()

    tv.bind("<Motion>", _on_motion)
    tv.bind("<Leave>", _hide_tip)
    tv.bind("<ButtonPress>", _hide_tip)
    tv.bind("<MouseWheel>", _hide_tip)
    root.bind("<FocusOut>", _hide_tip, add="+")


def _kill_selected_proc(tv, state, base_dir, root, status_bar):
    sel = tv.selection()
    if not sel or sel[0] not in state["row_map"]:
        messagebox.showinfo(tr("Sin selección", "No selection"), tr("Selecciona un proceso de la lista.", "Select a process from the list."))
        return
    r = state["row_map"][sel[0]]
    name = r.get("base_name", r["proc"])
    if _is_protected_name(name):
        messagebox.showwarning(tr("Proceso protegido", "Protected process"), tr(f"'{name}' es crítico del sistema y no debe cerrarse.", f"'{name}' is a critical system process and must not be terminated."))
        return
    if state["view_mode"] == "tree" and r["pid"] > 4:
        if not messagebox.askyesno(tr("Cerrar proceso", "End process"), tr(f"¿Cerrar '{name}' (PID {r['pid']})?", f"End '{name}' (PID {r['pid']})?")):
            return
        status_bar.start(tr(f"Cerrando {name} (PID {r['pid']})", f"Ending {name} (PID {r['pid']})"))
        ps = f"taskkill.exe /F /PID {r['pid']} /T 2>$null | Out-Null; Write-Output '[OK] Cerrado PID {r['pid']}'"
    else:
        if not messagebox.askyesno(tr("Cerrar proceso", "End process"), tr(f"¿Cerrar todas las instancias de '{name}.exe'?", f"End all instances of '{name}.exe'?")):
            return
        status_bar.start(tr(f"Cerrando {name}.exe", f"Ending {name}.exe"))
        ps = f"taskkill.exe /F /IM '{name}.exe' /T 2>$null | Out-Null; Write-Output '[OK] Cerrado: {name}.exe'"
    run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, tr(f"{name} cerrado", f"{name} ended") if ok else tr("No se pudo cerrar", "Could not end process"))))


def _run_engine_tick(ctx):
    now = time.monotonic()
    raw_procs, pid_stats, pid_meta = get_system_processes_extended()
    svcs_by_pid = get_running_services_by_pid()
    procs = _expand_svchost_procs(raw_procs, svcs_by_pid)
    tcp_map = get_tcp_connections_by_pid()
    pid_net, etw_remotes = ctx["etw"].snapshot()
    pid_disk_drives = ctx["disk_etw"].snapshot()
    for ep_pid, ep_val in etw_remotes.items():
        if ep_pid not in tcp_map or tcp_map[ep_pid][1] != "ESTABLISHED":
            tcp_map[ep_pid] = ep_val
    ctx["state"]["tcp_by_pid"] = tcp_map
    ctx["state"]["raw_procs"] = raw_procs
    ctx["state"]["svcs_by_pid"] = svcs_by_pid
    _apply_saved_cpu_rules(ctx["cfg"], procs)
    metrics = _compute_all_metrics(procs, pid_net, pid_stats, pid_meta, ctx["state"], ctx["store"], now, ctx["cpu_count"], ctx["my_pid"])
    ctx["etw"].prune_dead_pids(metrics["alive"])
    ctx["disk_etw"].prune_dead_pids(metrics["alive"])
    ctx["state"]["suspended_pids"].intersection_update(metrics["alive"])
    ctx["store"].flush()
    _update_tray_stats(ctx["tray"], ctx["state"], ctx["store"], metrics, now)
    for dead in [p for p in ctx["state"]["prev_cpu"] if p not in metrics["alive"]]:
        ctx["state"]["prev_cpu"].pop(dead, None)
        ctx["state"]["prev_pid_net"].pop(dead, None)
        ctx["state"]["exe_cache"].pop(dead, None)
    if ctx["is_active"]() and not ctx["state"]["paused"] and not ctx["state"]["closing"]:
        grouped_rows, pid_rows = _build_display_rows(procs, pid_meta, pid_net, pid_disk_drives, metrics, tcp_map, svcs_by_pid, ctx["state"], ctx["cfg"], ctx["store"])
        ctx["state"]["last_rows"] = grouped_rows
        ctx["state"]["last_pid_rows"] = pid_rows
        ctx["state"]["last_pid_meta"] = pid_meta
        ctx["state"]["last_intr_pct"] = metrics["intr_dpc_pct"]
        ctx["root"].after(0, lambda b=grouped_rows: _render_perf_rows(ctx["tv"], ctx["parent"], b, ctx["state"], ctx["search_var"]))


def build_performance_tab(parent, root, base_dir, status_bar, is_tab_active, on_exit=None):
    """Pestaña Rendimiento: vista Agrupado/Árbol (PID), iconos nativos, Priv/WS RAM, Descripción/Empresa, colores por tipo, Inspector y Buscador DLL."""
    cfg = load_deter_config(base_dir)
    cpu_count = max(1, os.cpu_count() or 4)
    etw_mon = EtwNetworkMonitor()
    etw_ok = etw_mon.start()
    disk_etw_mon = EtwDiskMonitor()
    disk_etw_mon.start()
    net_store = NetUsageStore(base_dir)
    tray = TrayMonitorIcon(
        os.path.join(base_dir, "assets", "nesasio.ico"),
        on_activate=lambda: (not state["closing"] and root.winfo_exists()) and root.after(0, lambda: (root.deiconify(), root.lift(), root.focus_force())),
        on_exit=lambda: (on_exit and root.winfo_exists()) and root.after(0, on_exit),
    )
    state = {
        "closing": False, "paused": False, "view_mode": "grouped", "mode_changed": False,
        "prev_cpu": {}, "prev_pid_net": {}, "prev_sys_perf": get_system_perf_counters(),
        "prev_hw_net": get_hardware_net_bytes(), "max_net_bps": 0.0, "last_net_tick": time.monotonic(),
        "exe_cache": {}, "gpu_by_pid": {}, "tcp_by_pid": {}, "fw_out": set(), "fw_in": set(),
        "svcs_by_pid": {}, "raw_procs": {}, "suspended_pids": set(),
        "tk_icons": {}, "icon_b64_ready": {}, "icon_pending": set(), "icon_queue": [],
        "net_idle_since": dict(cfg.get("net_idle_since", {})), "last_idle_save": time.monotonic(),
        "sort_col": "proc", "sort_desc": False, "initialized": False,
        "last_rows": [], "last_pid_rows": {}, "last_pid_meta": {}, "last_intr_pct": 0.0, "row_map": {},
    }
    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    bar.pack(fill="x", padx=12, pady=(8, 4))
    _build_legend_strip(parent)
    search_var = tk.StringVar()

    def update_headings():
        tv.heading("#0", text=tr("Proceso", "Process") + ((" ▼" if state["sort_desc"] else " ▲") if (state["sort_col"] == "proc" and state["view_mode"] == "grouped") else ""))
        for cid, h, *_ in _COL_DEFS:
            tv.heading(cid, text=tr(h[0], h[1]) + ((" ▼" if state["sort_desc"] else " ▲") if (state["sort_col"] == cid and state["view_mode"] == "grouped") else ""))

    def sort_by(col):
        if state["view_mode"] == "tree":
            return
        state["sort_desc"] = (not state["sort_desc"]) if state["sort_col"] == col else (col not in ("proc", "desc", "company", "remote", "state", "exe"))
        state["sort_col"] = col
        update_headings()
        _render_perf_rows(tv, parent, state["last_rows"], state, search_var, resort=True)

    def toggle_view():
        state["view_mode"] = "tree" if state["view_mode"] == "grouped" else "grouped"
        state["mode_changed"] = True
        state["btn_view"].config(text=tr("Vista: Árbol (PID)", "View: Tree (PID)") if state["view_mode"] == "tree" else tr("Vista: Agrupado", "View: Grouped"))
        update_headings()
        _render_perf_rows(tv, parent, state["last_rows"], state, search_var, resort=True)

    def jump_to_pid(pid, _pname):
        if state["view_mode"] != "tree":
            toggle_view()
        iid = f"pid:{pid}"
        if tv.exists(iid):
            tv.see(iid)
            tv.selection_set(iid)
            tv.focus(iid)

    def open_finder():
        open_module_finder(root, lambda: dict(state["raw_procs"]), on_jump_pid=jump_to_pid)

    tv = _build_perf_tree(parent, sort_by)
    update_headings()
    search_var.trace_add("write", lambda *_: _render_perf_rows(tv, parent, state["last_rows"], state, search_var, resort=True))
    kill_fn = lambda: _kill_selected_proc(tv, state, base_dir, root, status_bar)
    _build_perf_toolbar(bar, state, tv, cfg, base_dir, root, status_bar, cpu_count, search_var, etw_ok, kill_fn, toggle_view, open_finder)
    _bind_perf_context_menu(tv, root, state, base_dir, status_bar, kill_fn)
    ctx = {"cfg": cfg, "cpu_count": cpu_count, "my_pid": os.getpid(), "etw": etw_mon, "disk_etw": disk_etw_mon, "store": net_store, "tray": tray, "state": state, "tv": tv, "parent": parent, "root": root, "search_var": search_var, "is_active": is_tab_active}

    def aux_loop():
        while not state["closing"]:
            # Extraer iconos pendientes poco a poco en segundo plano (sin bloquear UI)
            batch = []
            while state["icon_queue"] and len(batch) < 8:
                batch.append(state["icon_queue"].pop(0))
            for ep in batch:
                if state["closing"]:
                    break
                b64 = extract_exe_icon_png_b64(ep, size=16)
                state["icon_b64_ready"][ep.lower()] = b64
            if is_tab_active() and not state["paused"]:
                state["fw_out"], state["fw_in"] = _query_fw_rules()
                state["gpu_by_pid"] = get_process_gpu_usage()
            if time.monotonic() - state["last_idle_save"] >= 60.0:
                state["last_idle_save"] = time.monotonic()
                cfg["net_idle_since"] = dict(state["net_idle_since"])
                save_deter_config(base_dir, cfg)
            for _ in range(30):
                if state["closing"]:
                    break
                time.sleep(0.1)

    def engine_loop():
        while not state["closing"]:
            try:
                _run_engine_tick(ctx)
            except OSError as exc:
                _LOG.debug("performance engine_loop tick error: %s", exc)
            for _ in range(20):
                if state["closing"]:
                    break
                time.sleep(0.1)

    def shutdown():
        state["closing"] = True
        cfg["net_idle_since"] = dict(state["net_idle_since"])
        save_deter_config(base_dir, cfg)
        tray.stop()
        net_store.flush(force=True)
        etw_mon.stop()
        disk_etw_mon.stop()

    threading.Thread(target=engine_loop, daemon=True).start()
    threading.Thread(target=aux_loop, daemon=True).start()
    return shutdown
