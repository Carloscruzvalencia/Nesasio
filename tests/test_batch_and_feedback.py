import os
import sys
import threading
import time
import tkinter as tk
import unittest
from unittest.mock import patch

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine  # noqa: E402
import panels  # noqa: E402
import win_api  # noqa: E402


class TestBatchAndFeedback(unittest.TestCase):
    def test_01_batch_script_markers_and_sanitization(self):
        script = audit_engine.build_batch_ps_script(
            "Deshabilitando",
            [
                ('Svc|A\n"Test"', "Write-Output '[OK] A'"),
                ("SvcB", "Write-Output '[OK] B'"),
            ],
        )
        self.assertIn("function Stop-NesasioService", script)
        self.assertIn("function Start-NesasioService", script)
        self.assertIn('Write-Output "@@STEP|1|2|Deshabilitando|Svc/A \'Test\'"', script)
        self.assertIn('Write-Output "@@STEP|2|2|Deshabilitando|SvcB"', script)
        self.assertIn("try {", script)
        self.assertIn("} catch {", script)

    def test_02_service_cmds_use_bounded_helpers(self):
        it = audit_engine.AuditItem("sys:DiagTrack", "DiagTrack", "Telemetría", "sys", expected_dword=4)
        self.assertIn("Stop-NesasioService", audit_engine.build_disable_cmd(it))
        self.assertIn("Stop-NesasioService", audit_engine.build_stop_cmd(it))
        self.assertIn("Stop-NesasioService", audit_engine.build_delete_cmd(it))
        self.assertIn("Start-NesasioService", audit_engine.build_enable_cmd(it))

    def test_03_global_status_bar_headless_and_mounted(self):
        # Headless mode stays safe no-op
        headless = panels.GlobalStatusBar()
        headless.start("X", total=3, on_cancel=lambda: None)
        headless.update_progress(1, 3, "Esperando cierre...")
        headless.update_detail("[OK] X")
        headless.finish(True, "Listo", "Detalle")
        headless.set_idle("Idle")

        # Mounted Tkinter mode updates widgets and triggers cancel callback
        root = tk.Tk()
        root.withdraw()
        try:
            cancelled = []
            logs_opened = []
            bar = panels.GlobalStatusBar(root, on_open_log=lambda: logs_opened.append(True))
            bar.start("Deshabilitar 2", total=2, on_cancel=lambda: cancelled.append(True))
            self.assertIn("Deshabilitar 2", bar._lbl_main.cget("text"))
            self.assertEqual(str(bar._btn_cancel.cget("state")), "normal")

            bar.update_progress(1, 2, detail="Esperando cierre de DiagTrack (1/5s)...", title="Deshabilitar 2 (1/2)")
            self.assertEqual(bar._lbl_main.cget("text"), "Deshabilitar 2 (1/2)")
            self.assertIn("Esperando cierre", bar._lbl_detail.cget("text"))
            self.assertEqual(bar._lbl_detail.cget("fg"), panels.WARN)
            self.assertEqual(int(bar._prog.cget("value")), 1)

            bar._trigger_cancel()
            self.assertEqual(cancelled, [True])
            self.assertEqual(str(bar._btn_cancel.cget("state")), "disabled")

            bar._trigger_log()
            self.assertEqual(logs_opened, [True])

            bar.finish(True, "Completado (2/2)", detail="[OK] Todo listo")
            self.assertEqual(bar._lbl_main.cget("text"), "Completado (2/2)")
            self.assertFalse(bar._running)

            bar.set_idle("Auditando")
            self.assertEqual(bar._lbl_main.cget("text"), "Auditando")
        finally:
            root.destroy()

    def test_04_run_ps_elevated_streaming_and_cancel(self):
        # Streaming test (mocking is_admin=True so it runs safely without UAC)
        lines = []
        done_ev = threading.Event()
        result = {}

        def _done(ok, log_txt):
            result["ok"] = ok
            result["log"] = log_txt
            done_ev.set()

        with patch.object(win_api, "is_admin", return_value=True):
            started = win_api.run_ps_elevated(
                "Write-Output '@@STEP|1|2|Probando|Uno'\nWrite-Output '[OK] Uno'\nWrite-Output '@@STEP|2|2|Probando|Dos'\nWrite-Output '[OK] Dos'",
                visible=False,
                on_progress=lines.append,
                on_done=_done,
            )
        self.assertTrue(started)
        self.assertTrue(done_ev.wait(timeout=10), "Streaming PowerShell timed out")
        self.assertTrue(result.get("ok"), f"Unexpected failure: {result}")
        self.assertIn("@@STEP|1|2|Probando|Uno", lines)
        self.assertIn("[OK] Dos", lines)

        # Cancel test
        cancel_ev = threading.Event()
        cancel_done = threading.Event()
        cancel_res = {}
        t0 = time.monotonic()

        def _cdone(ok, log_txt):
            cancel_res["ok"] = ok
            cancel_res["log"] = log_txt
            cancel_done.set()

        with patch.object(win_api, "is_admin", return_value=True):
            win_api.run_ps_elevated(
                "Write-Output '@@WAIT|Inicio'\nStart-Sleep -Seconds 30\nWrite-Output '[OK] No debe llegar'",
                visible=False,
                on_progress=lambda ln: cancel_ev.set() if "@@WAIT|" in ln else None,
                on_done=_cdone,
                cancel_event=cancel_ev,
            )
        self.assertTrue(cancel_done.wait(timeout=8), "Cancelled PowerShell did not stop promptly")
        self.assertFalse(cancel_res.get("ok"))
        self.assertNotIn("[OK] No debe llegar", cancel_res.get("log", ""))
        self.assertLess(time.monotonic() - t0, 8.0)


if __name__ == "__main__":
    unittest.main()
