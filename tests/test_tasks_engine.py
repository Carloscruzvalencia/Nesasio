import os
import sys
import unittest

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import tasks_engine  # noqa: E402


class TestTasksEngine(unittest.TestCase):
    def test_01_formatters_and_helpers(self):
        self.assertEqual(tasks_engine.format_task_result(0), "OK (0x0)")
        self.assertIn("Acceso denegado", tasks_engine.format_task_result(2147942405))
        self.assertEqual(tasks_engine.format_iso_date("2026-12-28T23:39:00"), "28/12/2026 23:39")
        self.assertEqual(tasks_engine.format_iso_date("1999-11-30 00:00"), "-")
        self.assertEqual(tasks_engine.top_folder_of(r"\Microsoft\Windows\Defrag"), "\\Microsoft")
        self.assertEqual(tasks_engine.top_folder_of("\\"), "\\")

        trigs = [
            {"Class": "MSFT_TaskDailyTrigger", "StartBoundary": "2026-12-28T23:39:00", "Enabled": True, "Repetition": "1h"},
            {"Class": "MSFT_TaskLogonTrigger", "StartBoundary": "", "Enabled": True, "Repetition": ""},
        ]
        summary = tasks_engine.format_triggers_summary(trigs)
        self.assertIn("Diario (23:39)", summary)
        self.assertIn("c/1h", summary)
        self.assertIn("Al iniciar sesión", summary)

        self.assertTrue(tasks_engine.is_critical_task(r"\Microsoft\Windows\Windows Defender\Windows Defender Scan"))
        self.assertFalse(tasks_engine.is_critical_task(r"\GoogleSystem\GoogleUpdater\Check"))

    def test_02_resolve_executable_path(self):
        p = tasks_engine.resolve_executable_path(r"%SystemRoot%\System32\cmd.exe")
        self.assertTrue(os.path.isfile(p))
        self.assertTrue(p.lower().endswith("cmd.exe"))

    def test_03_live_query_tasks_detailed(self):
        rows = tasks_engine.query_all_tasks_detailed(timeout=20, include_signatures=False, include_forensics=False)
        self.assertIsInstance(rows, list)
        self.assertGreater(len(rows), 0)
        sample = rows[0]
        for k in ("full_path", "name", "folder", "state", "who", "created", "triggers_text", "action_text", "signature"):
            self.assertIn(k, sample)


if __name__ == "__main__":
    unittest.main()
