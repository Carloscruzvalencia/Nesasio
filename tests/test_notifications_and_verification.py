import os
import sys
import unittest

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine
from notifications_panel import NotificationStore
from tasks_engine import verify_task_disabled_status


class TestNotificationsAndVerification(unittest.TestCase):
    def test_01_notification_store_dedup_filter_read_clear(self):
        store = NotificationStore(max_items=10, dedup_sec=60.0)
        self.assertTrue(store.push("reenabled", "DiagTrack", "Start=2"))
        # Duplicate within window is skipped
        self.assertFalse(store.push("reenabled", "DiagTrack", "Start=2"))
        self.assertTrue(store.push("error", "WSearch", "Acceso denegado (5)"))
        self.assertTrue(store.push("start_attempt", "CrossDevice", "Auto-Kill #1"))
        self.assertEqual(store.unread_count(), 3)
        self.assertEqual(len(store.snapshot("error")), 1)
        self.assertEqual(len(store.snapshot("reenabled")), 1)
        self.assertEqual(len(store.snapshot("all")), 3)
        store.mark_all_read()
        self.assertEqual(store.unread_count(), 0)
        store.clear()
        self.assertEqual(len(store.snapshot("all")), 0)

    def test_02_verify_task_disabled_status(self):
        t_dis = {"state": "Deshabilitada", "anomaly": "", "exe_resolved": r"C:\Apps\foo.exe"}
        lbl, checks, ok = verify_task_disabled_status(t_dis, "<Task><Settings><Enabled>false</Enabled></Settings></Task>", set())
        self.assertTrue(ok)
        self.assertIn("Confirmada", lbl)
        self.assertTrue(any("false" in c for c in checks))

        # API disabled but XML still true
        lbl2, _, ok2 = verify_task_disabled_status(t_dis, "<Task><Settings><Enabled>true</Enabled></Settings></Task>", set())
        self.assertFalse(ok2)
        self.assertIn("parcial", lbl2)

        # API disabled but exe running
        lbl3, _, ok3 = verify_task_disabled_status(t_dis, "<Task><Settings><Enabled>false</Enabled></Settings></Task>", {"foo"})
        self.assertFalse(ok3)
        self.assertIn("parcial", lbl3)

        # Anomaly flagged
        t_anom = {"state": "Deshabilitada", "anomaly": "⚠ SD ausente", "exe_resolved": ""}
        lbl4, _, ok4 = verify_task_disabled_status(t_anom, "", set())
        self.assertFalse(ok4)
        self.assertIn("Anomalía", lbl4)

        # API Ready
        t_rdy = {"state": "Lista", "anomaly": "", "exe_resolved": ""}
        _, _, ok5 = verify_task_disabled_status(t_rdy, "<Task><Settings><Enabled>true</Enabled></Settings></Task>", set())
        self.assertFalse(ok5)

    def test_03_commands_report_errors_explicitly(self):
        svc = audit_engine.AuditItem("sys:DiagTrack", "DiagTrack", "Telemetría", "sys", expected_dword=4)
        task = audit_engine.AuditItem(r"task:\Microsoft\Foo", r"\Microsoft\Foo", "Tarea", "task")
        proc = audit_engine.AuditItem("proc:widgetservice.exe", "WidgetService.exe", "Procesos", "proc")
        for cmd in (
            audit_engine.build_disable_cmd(svc),
            audit_engine.build_enable_cmd(svc),
            audit_engine.build_stop_cmd(svc),
            audit_engine.build_delete_cmd(svc),
            audit_engine.build_disable_cmd(task),
            audit_engine.build_enable_cmd(task),
            audit_engine.build_disable_cmd(proc),
            audit_engine.build_stop_cmd(proc),
        ):
            self.assertIsNotNone(cmd)
            self.assertIn("[ERROR]", cmd)


if __name__ == "__main__":
    unittest.main()
