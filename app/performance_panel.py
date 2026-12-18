import logging
import os
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

from net_etw import EtwNetworkMonitor, NetUsageStore
from panels import (
    ACCENT,
    BG,
    BORDER,
    DIM,
    MUTED,
    SURFACE,
    TEXT,
    WARN,
    ZEBRA_ALT,
    make_btn,
)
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
    get_system_processes_snapshot,
    get_tcp_connections_by_pid,
    load_deter_config,
    run_ps_capture,
    run_ps_elevated,
    save_deter_config,
    set_process_affinity,
    set_process_priority,
)

_LOG = logging.getLogger("nesasio")

PROTECTED_PROCS = {
    "system", "idle", "system idle process", "secure system", "registry",
    "memory compression", "smss", "csrss", "wininit", "services",
    "lsass", "lsaiso", "svchost", "winlogon", "dwm", "fontdrvhost",
    "audiodg", "msmpeng", "mpdefendercoreservice", "nissrv",
    "securityhealthservice", "explorer", "python", "pythonw",
}

_COL_DEFS = [
    ("proc", "Nombre", 140, "w", True),
    ("tx", "Red Env.", 76, "e", False),
    ("rx", "Red Rec.", 76, "e", False),
    ("net_day", "Red Hoy", 78, "e", False),
    ("net_mon", "Red Mes", 80, "e", False),
    ("disk", "Disco E/S", 80, "e", False),
    ("cnt", "Inst.", 44, "center", False),
    ("pid", "PID", 58, "center", False),
    ("handles", "Handles", 66, "center", False),
    ("cpu", "CPU %", 54, "center", False),
    ("gpu", "GPU %", 54, "center", False),
    ("ram", "RAM MB", 66, "center", False),
    ("remote", "Destino remoto", 140, "w", True),
    ("state", "Estado", 100, "center", False),
    ("exe", "Ruta ejecutable", 220, "w", True),
]

_FW_STATE_MAP = {
    (True, True): "BLOQ (Env+Rec)",
    (True, False): "BLOQ (Envío)",
    (False, True): "BLOQ (Recibir)",
}


def _is_protected_name(name):
    low = name.lower()
    return low in PROTECTED_PROCS or low.startswith("svchost [")


def _row_tag(r, idx):
    if r["fw_blocked"] or r["high_load"]:
        return "high"
    if r["handles"] >= 1500:
        return "med"
    if r["has_rule"]:
        return "rule"
    if r["is_prot"]:
        return "crit_e" if idx % 2 == 0 else "crit_o"
    if r["state"] in ("ESTABLISHED", "UDP/QUIC"):
        return "net"
    return "e" if idx % 2 == 0 else "o"


def _row_vals(r):
    return (
        r["proc"], format_bytes(r["tx"]), format_bytes(r["rx"]),
        format_bytes(r["net_day"]), format_bytes(r["net_mon"]), format_bytes(r["disk"]),
        r["cnt"], r["pid"], f"{r['handles']:,}",
        f"{r['cpu']:.1f}%", f"{r['gpu']:.1f}%", f"{r['ram']:.1f}",
        r["remote"], r["state"], r["exe"],
    )


def _resolve_proc_state(fw_o, fw_i, net_st, rmeta, main_pid):
    fw_lbl = _FW_STATE_MAP.get((fw_o, fw_i))
    if fw_lbl:
        return fw_lbl
    if net_st != "-":
        return net_st
    if rmeta:
        return rmeta["priority"]
    return get_process_priority(main_pid) if main_pid else "-"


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
    if direction == "both":
        ps = (
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_Out_{pname}' -ErrorAction SilentlyContinue; "
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_In_{pname}' -ErrorAction SilentlyContinue; "
            f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{pname}' -ErrorAction SilentlyContinue; "
            f"Write-Output '[OK] Bloqueos Firewall eliminados para: {pname}'"
        )
        return ps, f"Restaurando red completa para {pname}", None
    is_out = direction == "out"
    rule = f"NesasioBlock_{'Out' if is_out else 'In'}_{pname}"
    fw_dir = "Outbound" if is_out else "Inbound"
    verb_es = "enviar datos" if is_out else "recibir datos"
    if block:
        if not exe or exe == "-" or not os.path.exists(exe):
            return None, "", f"No se pudo obtener la ruta ejecutable de '{pname}' (ejecuta Nesasio como Administrador)."
        ps = (
            f"Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; "
            f"New-NetFirewallRule -DisplayName '{rule}' -Direction {fw_dir} -Program '{exe.replace(chr(39), chr(39)*2)}' -Action Block -Profile Any | Out-Null; "
            f"Write-Output '[OK] Prohibido {verb_es}: {pname}'"
        )
        return ps, f"Prohibiendo {verb_es} a {pname}", None
    legacy = f"Remove-NetFirewallRule -DisplayName 'NesasioBlock_{pname}' -ErrorAction SilentlyContinue; " if is_out else ""
    ps = f"{legacy}Remove-NetFirewallRule -DisplayName '{rule}' -ErrorAction SilentlyContinue; Write-Output '[OK] Permitido {verb_es}: {pname}'"
    return ps, f"Permitiendo {verb_es} a {pname}", None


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


def _accumulate_pid_metrics(pname, pids, pid_net, pid_stats, state, net_store, now, cpu_count, my_pid):
    p_sum, tx_sum, rx_sum, io_sum, h_sum, ram_sum = 0.0, 0, 0, 0, 0, 0.0
    tot_rd, tot_wr = 0, 0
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
        h_c, ram_c, ct, rd_c, wr_c = st_info
        h_sum += h_c
        ram_sum += ram_c
        io_sum += rd_c + wr_c
        tot_rd += rd_c
        tot_wr += wr_c
        if pid not in (0, my_pid):
            prev = state["prev_cpu"].get(pid)
            state["prev_cpu"][pid] = (ct, now)
            if prev and (now - prev[1]) > 0.2:
                pct = ((ct - prev[0]) / ((now - prev[1]) * cpu_count)) * 100.0
                p_sum += max(0.0, min(100.0, pct))
    return p_sum, tx_sum, rx_sum, io_sum, h_sum, ram_sum, tot_rd, tot_wr


def _compute_all_metrics(procs, pid_net, pid_stats, state, net_store, now, cpu_count, my_pid):
    new_pct, new_tx, new_rx, new_disk = {}, {}, {}, {}
    h_by_proc, ram_by_proc = {}, {}
    tot_disk_rd, tot_disk_wr = 0, 0
    alive_pids = set()
    for pname, pids in procs.items():
        alive_pids.update(pids)
        p_sum, tx_sum, rx_sum, io_sum, h_sum, ram_sum, rd_s, wr_s = _accumulate_pid_metrics(
            pname, pids, pid_net, pid_stats, state, net_store, now, cpu_count, my_pid,
        )
        tot_disk_rd += rd_s
        tot_disk_wr += wr_s
        h_by_proc[pname] = h_sum
        ram_by_proc[pname] = round(ram_sum, 1)
        new_pct[pname] = round(min(100.0, p_sum), 1)
        new_tx[pname] = tx_sum
        new_rx[pname] = rx_sum
        new_disk[pname] = max(0, io_sum - (tx_sum + rx_sum))
    return {
        "pct": new_pct, "tx": new_tx, "rx": new_rx, "disk": new_disk,
        "handles": h_by_proc, "ram": ram_by_proc,
        "tot_rd": tot_disk_rd, "tot_wr": tot_disk_wr, "alive": alive_pids,
    }


def _resolve_exe_path(main_pid, pname, state):
    if not main_pid:
        return "-"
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


def _build_display_rows(procs, metrics, tcp_map, state, cfg, net_store):
    gpu_map = state["gpu_by_pid"]
    built = []
    for pname, pids in procs.items():
        if pname == "system idle process":
            continue
        h_cnt = metrics["handles"].get(pname, 0)
        main_pid, remote, net_st = _pick_main_pid_and_remote(pids, tcp_map)
        exe_path = _resolve_exe_path(main_pid, pname, state)
        cpu_v = metrics["pct"].get(pname, 0.0)
        gpu_v = round(min(100.0, sum(gpu_map.get(pid, 0.0) for pid in pids)), 1)
        rmeta = cfg.get("cpu_rules", {}).get(pname)
        is_prot = _is_protected_name(pname)
        pl = pname.lower()
        fw_o, fw_i = pl in state["fw_out"], pl in state["fw_in"]
        st_show = _resolve_proc_state(fw_o, fw_i, net_st, rmeta, main_pid)
        d_day, d_mon = net_store.get_totals(pname)
        built.append({
            "proc": pname, "tx": metrics["tx"].get(pname, 0), "rx": metrics["rx"].get(pname, 0),
            "net_day": d_day, "net_mon": d_mon, "disk": metrics["disk"].get(pname, 0),
            "cnt": len(pids), "pid": main_pid, "handles": h_cnt,
            "cpu": cpu_v, "gpu": gpu_v, "ram": metrics["ram"].get(pname, 0.0),
            "remote": remote, "state": st_show, "exe": exe_path,
            "has_rule": bool(rmeta), "is_prot": is_prot, "fw_blocked": fw_o or fw_i,
            "high_load": (h_cnt >= 2000 or cpu_v >= 50.0 or gpu_v >= 50.0) and not is_prot,
        })
    return built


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


def _render_perf_rows(tv, parent, rows, state, search_var, resort=False):
    if state["closing"] or not parent.winfo_exists():
        return
    q = search_var.get().strip().lower().replace("_", " ").replace("-", " ")
    toks = q.split() if q else []
    filtered = [
        r for r in rows
        if not toks or all(t in f"{r['proc']} {r['pid']} {r['remote']} {r['state']} {r['exe']}".lower().replace("_", " ").replace("-", " ") for t in toks)
    ]
    by_name = {r["proc"]: r for r in filtered}
    state["row_map"] = by_name

    if resort or not state["initialized"]:
        state["initialized"] = bool(filtered)
        col = state["sort_col"]
        filtered.sort(key=lambda r, c=col: r.get(c, r["proc"]), reverse=state["sort_desc"])
        sel = tv.selection()
        tv.delete(*tv.get_children())
        for idx, r in enumerate(filtered):
            tv.insert("", "end", iid=r["proc"], values=_row_vals(r), tags=(_row_tag(r, idx),))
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
        tv.item(iid, values=_row_vals(by_name[iid]), tags=(_row_tag(by_name[iid], idx),))
    next_idx = len(cur_children)
    for r in filtered:
        if r["proc"] not in existing_set:
            tv.insert("", "end", iid=r["proc"], values=_row_vals(r), tags=(_row_tag(r, next_idx),))
            next_idx += 1


def _build_perf_tree(parent, state, on_sort):
    wrap = tk.Frame(parent, bg=BG, highlightbackground=BORDER, highlightthickness=1)
    wrap.pack(fill="both", expand=True, padx=12, pady=(0, 10))
    cols = tuple(c[0] for c in _COL_DEFS)
    tv = ttk.Treeview(wrap, columns=cols, show="headings", style="Dark.Treeview")
    for cid, h, w, anc, st in _COL_DEFS:
        tv.heading(cid, text=h, command=lambda c=cid: on_sort(c))
        tv.column(cid, width=w, anchor=anc, minwidth=48, stretch=st)
    vsb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=vsb.set)
    tv.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    for tag, bg, fg in [
        ("e", BG, MUTED), ("o", ZEBRA_ALT, MUTED),
        ("crit_e", BG, DIM), ("crit_o", ZEBRA_ALT, DIM),
        ("high", "#261316", "#F87171"), ("med", "#241D12", WARN),
        ("net", BG, TEXT), ("rule", "#142033", TEXT),
    ]:
        tv.tag_configure(tag, background=bg, foreground=fg)
    return tv


def _build_perf_toolbar(bar, state, tv, cfg, base_dir, root, status_bar, cpu_count, search_var, etw_ok, kill_fn):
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
        btn_pause.config(text="Reanudar" if state["paused"] else "Pausar")

    def restart_explorer():
        status_bar.start("Reiniciando explorer.exe")
        ps = "Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }; Write-Output '[OK] Explorer reiniciado'"
        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, "Explorer reiniciado · Identificadores liberados")))

    def apply_cpu_rule(save_persistent):
        sel = tv.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
            return
        pname = sel[0]
        if _is_protected_name(pname):
            messagebox.showwarning("Proceso protegido", f"'{pname}' es un proceso crítico del sistema.")
            return
        prio, aff_lbl = prio_var.get(), aff_var.get()
        mask = aff_presets.get(aff_lbl, (1 << cpu_count) - 1)
        ok_cnt = sum(1 for pid in get_all_processes().get(pname, []) if set_process_priority(pid, prio) or set_process_affinity(pid, mask))
        if save_persistent:
            cfg["cpu_rules"][pname] = {"priority": prio, "affinity": mask, "affinity_label": aff_lbl}
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, f"Regla guardada: {pname} -> {prio} / {aff_lbl}")
        else:
            status_bar.finish(ok_cnt > 0, f"Aplicado a {pname} ({ok_cnt} instancia(s))" if ok_cnt else f"No se pudo modificar {pname} (requiere Admin)")

    def remove_cpu_rule():
        sel = tv.selection()
        if sel and sel[0] in cfg["cpu_rules"]:
            del cfg["cpu_rules"][sel[0]]
            save_deter_config(base_dir, cfg)
            status_bar.finish(True, f"Regla eliminada para {sel[0]}")

    btn_pause = make_btn(bar, "Pausar", toggle_pause, "neutral", 8, 4, 9)
    btn_pause.pack(side="left", padx=(0, 4))
    make_btn(bar, "Reiniciar Explorer", restart_explorer, "neutral", 8, 4, 9).pack(side="left", padx=(0, 6))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    ttk.Combobox(bar, textvariable=prio_var, state="readonly", width=11, style="Dark.TCombobox", values=list(PRIORITY_CLASSES.keys())).pack(side="left", padx=(4, 6))
    ttk.Combobox(bar, textvariable=aff_var, state="readonly", width=16, style="Dark.TCombobox", values=list(aff_presets.keys())).pack(side="left", padx=(0, 6))
    make_btn(bar, "Aplicar", lambda: apply_cpu_rule(False), "neutral", 8, 4, 9).pack(side="left", padx=(0, 4))
    make_btn(bar, "Guardar regla", lambda: apply_cpu_rule(True), "primary", 10, 4, 9).pack(side="left", padx=(0, 4))
    make_btn(bar, "Quitar regla", remove_cpu_rule, "neutral", 8, 4, 9).pack(side="left", padx=(0, 8))
    tk.Frame(bar, bg=BORDER, width=1).pack(side="left", fill="y", padx=4, pady=2)
    tk.Label(bar, text="Buscar", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(6, 6))
    tk.Entry(bar, textvariable=search_var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", width=18, font=("Segoe UI", 9), highlightbackground=BORDER, highlightthickness=1).pack(side="left", ipady=3)
    make_btn(bar, "Cerrar proceso", kill_fn, "danger", 10, 4, 9).pack(side="right")
    if not etw_ok:
        tk.Label(bar, text="Red TCP/UDP: requiere Admin", bg="#241D12", fg=WARN, font=("Segoe UI", 8, "bold"), padx=8, pady=3).pack(side="right", padx=(0, 8))


def _bind_perf_context_menu(tv, root, state, base_dir, status_bar, kill_fn):
    def firewall_toggle(direction, block=True):
        sel = tv.selection()
        if not sel or sel[0] not in state["row_map"]:
            return
        r = state["row_map"][sel[0]]
        ps, title, err = _build_fw_command(r["proc"], r["exe"], direction, block)
        if err:
            messagebox.showwarning("Ruta no disponible", err)
            return
        status_bar.start(title)

        def _after(ok, _l):
            state["fw_out"], state["fw_in"] = _query_fw_rules()
            root.after(0, lambda: status_bar.finish(ok, title + (" · OK" if ok else " · Error")))

        run_ps_elevated(ps, visible=False, cwd=base_dir, on_done=_after)

    def on_right_click(ev):
        rid = tv.identify_row(ev.y)
        if not rid:
            return
        tv.selection_set(rid)
        pl = rid.lower()
        out_blk, in_blk = pl in state["fw_out"], pl in state["fw_in"]
        m = tk.Menu(root, tearoff=0, bg=SURFACE, fg=TEXT, activebackground=ACCENT, activeforeground="#FFFFFF")
        m.add_command(
            label="Permitir enviar datos (Quitar bloqueo)" if out_blk else "Prohibir enviar datos (Firewall)",
            command=lambda: firewall_toggle("out", not out_blk),
        )
        m.add_command(
            label="Permitir recibir datos (Quitar bloqueo)" if in_blk else "Prohibir recibir datos (Firewall)",
            command=lambda: firewall_toggle("in", not in_blk),
        )
        if out_blk or in_blk:
            m.add_command(label="Quitar todos los bloqueos Firewall", command=lambda: firewall_toggle("both", False))
        m.add_separator()
        m.add_command(label="Cerrar proceso", command=kill_fn)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    tv.bind("<Button-3>", on_right_click)


def _kill_selected_proc(tv, base_dir, root, status_bar):
    sel = tv.selection()
    if not sel:
        messagebox.showinfo("Sin selección", "Selecciona un proceso de la lista.")
        return
    name = sel[0]
    if _is_protected_name(name):
        messagebox.showwarning("Proceso protegido", f"'{name}' es crítico del sistema y no debe cerrarse.")
        return
    if not messagebox.askyesno("Cerrar proceso", f"¿Cerrar todas las instancias de '{name}.exe'?"):
        return
    status_bar.start(f"Cerrando {name}.exe")
    run_ps_elevated(
        f"taskkill.exe /F /IM '{name}.exe' /T 2>$null | Out-Null; Write-Output '[OK] Cerrado: {name}.exe'",
        visible=False, cwd=base_dir,
        on_done=lambda ok, _l: root.after(0, lambda: status_bar.finish(ok, f"{name}.exe cerrado" if ok else "No se pudo cerrar")),
    )


def _run_engine_tick(ctx):
    now = time.monotonic()
    raw_procs, pid_stats = get_system_processes_snapshot()
    procs = _expand_svchost_procs(raw_procs, get_running_services_by_pid())
    tcp_map = get_tcp_connections_by_pid()
    pid_net, etw_remotes = ctx["etw"].snapshot()
    for ep_pid, ep_val in etw_remotes.items():
        if ep_pid not in tcp_map or tcp_map[ep_pid][1] != "ESTABLISHED":
            tcp_map[ep_pid] = ep_val
    ctx["state"]["tcp_by_pid"] = tcp_map
    _apply_saved_cpu_rules(ctx["cfg"], procs)
    metrics = _compute_all_metrics(procs, pid_net, pid_stats, ctx["state"], ctx["store"], now, ctx["cpu_count"], ctx["my_pid"])
    ctx["etw"].prune_dead_pids(metrics["alive"])
    ctx["store"].flush()
    _update_tray_stats(ctx["tray"], ctx["state"], ctx["store"], metrics, now)
    for dead in [p for p in ctx["state"]["prev_cpu"] if p not in metrics["alive"]]:
        ctx["state"]["prev_cpu"].pop(dead, None)
        ctx["state"]["prev_pid_net"].pop(dead, None)
        ctx["state"]["exe_cache"].pop(dead, None)
    if ctx["is_active"]() and not ctx["state"]["paused"] and not ctx["state"]["closing"]:
        built = _build_display_rows(procs, metrics, tcp_map, ctx["state"], ctx["cfg"], ctx["store"])
        ctx["state"]["last_rows"] = built
        ctx["root"].after(0, lambda b=built: _render_perf_rows(ctx["tv"], ctx["parent"], b, ctx["state"], ctx["search_var"]))


def build_performance_tab(parent, root, base_dir, status_bar, is_tab_active, on_exit=None):
    """Pestaña unificada Rendimiento: Red TCP/UDP, Disco E/S, Instancias, PID, Handles, CPU, GPU, RAM, Destino, Estado y Ruta."""
    cfg = load_deter_config(base_dir)
    cpu_count = max(1, os.cpu_count() or 4)
    etw_mon = EtwNetworkMonitor()
    etw_ok = etw_mon.start()
    net_store = NetUsageStore(base_dir)
    tray = TrayMonitorIcon(
        os.path.join(base_dir, "assets", "nesasio.ico"),
        on_activate=lambda: (not state["closing"] and root.winfo_exists()) and root.after(0, lambda: (root.deiconify(), root.lift(), root.focus_force())),
        on_exit=lambda: (on_exit and root.winfo_exists()) and root.after(0, on_exit),
    )
    state = {
        "closing": False, "paused": False, "prev_cpu": {}, "prev_pid_net": {},
        "prev_hw_net": get_hardware_net_bytes(), "max_net_bps": 0.0, "last_net_tick": time.monotonic(),
        "exe_cache": {}, "gpu_by_pid": {}, "tcp_by_pid": {}, "fw_out": set(), "fw_in": set(),
        "sort_col": "proc", "sort_desc": False, "initialized": False, "last_rows": [], "row_map": {},
    }
    bar = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    bar.pack(fill="x", padx=12, pady=(8, 8))
    search_var = tk.StringVar()

    def update_headings():
        for cid, h, *_ in _COL_DEFS:
            tv.heading(cid, text=h + ((" ▼" if state["sort_desc"] else " ▲") if state["sort_col"] == cid else ""))

    def sort_by(col):
        state["sort_desc"] = (not state["sort_desc"]) if state["sort_col"] == col else (col not in ("proc", "remote", "state", "exe"))
        state["sort_col"] = col
        update_headings()
        _render_perf_rows(tv, parent, state["last_rows"], state, search_var, resort=True)

    tv = _build_perf_tree(parent, state, sort_by)
    update_headings()
    search_var.trace_add("write", lambda *_: _render_perf_rows(tv, parent, state["last_rows"], state, search_var, resort=True))
    kill_fn = lambda: _kill_selected_proc(tv, base_dir, root, status_bar)
    _build_perf_toolbar(bar, state, tv, cfg, base_dir, root, status_bar, cpu_count, search_var, etw_ok, kill_fn)
    _bind_perf_context_menu(tv, root, state, base_dir, status_bar, kill_fn)
    ctx = {"cfg": cfg, "cpu_count": cpu_count, "my_pid": os.getpid(), "etw": etw_mon, "store": net_store, "tray": tray, "state": state, "tv": tv, "parent": parent, "root": root, "search_var": search_var, "is_active": is_tab_active}

    def aux_loop():
        while not state["closing"]:
            if is_tab_active() and not state["paused"]:
                state["fw_out"], state["fw_in"] = _query_fw_rules()
                state["gpu_by_pid"] = get_process_gpu_usage()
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
        tray.stop()
        net_store.flush(force=True)
        etw_mon.stop()

    threading.Thread(target=engine_loop, daemon=True).start()
    threading.Thread(target=aux_loop, daemon=True).start()
    return shutdown
