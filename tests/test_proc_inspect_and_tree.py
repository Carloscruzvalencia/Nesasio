import base64
import os
import sys
import time
import tkinter as tk
import unittest
from unittest.mock import patch

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine  # noqa: E402
import catalogs  # noqa: E402
import performance_panel  # noqa: E402
import proc_inspect  # noqa: E402
import shield_rules  # noqa: E402
import win_api  # noqa: E402


class TestProcInspectAndTree(unittest.TestCase):
    def test_01_extended_snapshot_and_backwards_compat(self):
        procs, stats, meta = win_api.get_system_processes_extended()
        my_pid = os.getpid()
        self.assertIn(my_pid, stats)
        self.assertIn(my_pid, meta)
        self.assertEqual(len(stats[my_pid]), 5)
        self.assertIn("ppid", meta[my_pid])
        self.assertIn("ws_mb", meta[my_pid])
        self.assertIn("priv_mb", meta[my_pid])
        self.assertIn("threads", meta[my_pid])
        self.assertGreater(meta[my_pid]["ws_mb"], 0.0)

        p2, s2 = win_api.get_system_processes_snapshot()
        self.assertIn(my_pid, s2)
        self.assertGreater(len(p2), 10)

    def test_02_build_process_tree_and_cycle_guard(self):
        meta = {
            4: {"ppid": 0, "name": "System", "create_time": 1},
            100: {"ppid": 4, "name": "services", "create_time": 2},
            200: {"ppid": 100, "name": "svchost", "create_time": 3},
            # PID reuse cycle: 300 claims parent 301 created later
            300: {"ppid": 301, "name": "appA", "create_time": 10},
            301: {"ppid": 300, "name": "appB", "create_time": 20},
        }
        roots, children = proc_inspect.build_process_tree(meta)
        self.assertIn(4, roots)
        self.assertIn(100, children[4])
        self.assertIn(200, children[100])
        # Cycle broken: 300 promoted to root, 301 is child of 300
        self.assertIn(300, roots)
        self.assertIn(301, children[300])

    def test_03_version_info_and_builtin_kernel_info(self):
        ps_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        desc, comp = proc_inspect.get_file_version_info(ps_exe, "powershell")
        self.assertTrue(desc, "Expected FileDescription for powershell.exe")
        self.assertIn("Microsoft", comp)

        d_idle, c_idle = proc_inspect.get_file_version_info("", "System Idle Process")
        self.assertIn("CPU", d_idle)
        self.assertIn("Microsoft", c_idle)

        d_int, _ = proc_inspect.get_file_version_info("", "Interrupts")
        self.assertIn("Interrupts", d_int)

    def test_04_cpu_idle_interrupts_and_format(self):
        s1 = proc_inspect.get_system_perf_counters()
        self.assertIsNotNone(s1)
        time.sleep(0.15)
        s2 = proc_inspect.get_system_perf_counters()
        idle_pct, intr_pct = proc_inspect.compute_cpu_idle_and_interrupts(s1, s2)
        self.assertGreaterEqual(idle_pct, 0.0)
        self.assertLessEqual(idle_pct, 100.0)
        self.assertGreaterEqual(intr_pct, 0.0)
        self.assertLessEqual(intr_pct, 100.0)

        self.assertEqual(proc_inspect.format_cpu_pct(0.0), "0.0%")
        self.assertEqual(proc_inspect.format_cpu_pct(0.004), "< 0.01%")
        self.assertEqual(proc_inspect.format_cpu_pct(0.05), "0.05%")
        self.assertEqual(proc_inspect.format_cpu_pct(4.82), "4.8%")

    def test_05_cmdline_modules_and_dll_finder(self):
        my_pid = os.getpid()
        cmd = proc_inspect.get_process_cmdline(my_pid)
        self.assertTrue(cmd, "Expected non-empty cmdline for current process")
        mods = proc_inspect.get_process_modules(my_pid, max_items=100)
        self.assertGreater(len(mods), 5)
        hits = proc_inspect.find_processes_using_module("kernel32.dll", {"python": [my_pid]})
        self.assertTrue(any(h[0] == my_pid and "kernel32" in h[2].lower() for h in hits))

    def test_06_signature_and_exe_icon_extraction(self):
        cmd_exe = r"C:\Windows\System32\cmd.exe"
        sig = proc_inspect.verify_file_signature(cmd_exe)
        self.assertEqual(sig, "Firmada (OK)", f"Unexpected signature result for cmd.exe: {sig}")

        b64 = proc_inspect.extract_exe_icon_png_b64(r"C:\Windows\explorer.exe", size=16)
        self.assertTrue(b64, "Expected PNG icon from explorer.exe")
        raw = base64.b64decode(b64)
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        root = tk.Tk()
        root.withdraw()
        try:
            img = tk.PhotoImage(data=b64)
            self.assertEqual(img.width(), 16)
            self.assertEqual(img.height(), 16)
        finally:
            root.destroy()

    def test_07_ifeo_alive_warning_and_new_catalog_entries(self):
        it = audit_engine.AuditItem("proc:CrossDeviceResume", "CrossDeviceResume", "Proceso / App", "proc")
        with patch.object(audit_engine, "read_reg_value", return_value=r"C:\Windows\System32\systray.exe"):
            active, re_en, est, det = audit_engine.eval_item(it, {}, {"crossdeviceresume": [5396]}, {}, {})
        self.assertTrue(active)
        self.assertTrue(re_en)
        self.assertEqual(est, "ACTIVO (IFEO pendiente)")
        self.assertIn("5396", det)

        for key in ("browser_assistant", "opera_crashreporter", "esif_uf", "wudfhost", "lsaiso", "secure system", "registry", "defendersessionhelper", "mpdefendercoreservice", "nissrv"):
            self.assertIn(key, catalogs.IMPACT_MAP)

        for prot in ("secure system", "lsaiso", "mpdefendercoreservice", "defendersessionhelper", "nissrv", "wudfhost", "esif_uf", "interrupts"):
            self.assertIn(prot, shield_rules.CRITICAL_PROCESS_NAMES)
            self.assertTrue(performance_panel._is_protected_name(prot))

    def test_08_net_idle_tracker_and_badge(self):
        tracker = {}
        self.assertEqual(performance_panel.update_net_idle_tracker(tracker, "foo", False, 100.0), 0.0)
        # 1 hora: aún sin icono ⏱
        self.assertEqual(performance_panel.format_net_idle(3600.0), "1h")
        # 5 días: muestra icono ⏱ 5d
        five_days = 5 * 86400.0
        self.assertEqual(performance_panel.update_net_idle_tracker(tracker, "foo", False, 100.0 + five_days), five_days)
        self.assertEqual(performance_panel.format_net_idle(five_days), "⏱ 5d")
        self.assertEqual(performance_panel.format_net_idle(five_days, blocked=True), "-")
        self.assertEqual(performance_panel.format_net_idle(five_days, protected=True), "-")
        self.assertEqual(performance_panel.update_net_idle_tracker(tracker, "foo", True, 200.0 + five_days), 0.0)
        self.assertEqual(performance_panel.format_net_idle(0.0), "-")


if __name__ == "__main__":
    unittest.main()
