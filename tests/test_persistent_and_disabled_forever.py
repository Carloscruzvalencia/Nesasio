import os
import sys
import unittest
from unittest.mock import patch

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine
import i18n


class TestPersistentAndDisabledForever(unittest.TestCase):
    def test_01_audit_item_auto_disables_slot_and_reset(self):
        it = audit_engine.AuditItem("sys:DiagTrack", "DiagTrack", "Telemetría", "sys", expected_dword=4)
        self.assertEqual(it.auto_disables, 0)
        it.auto_disables = 3
        it.reset()
        self.assertEqual(it.auto_disables, 0)

    def test_02_force_disable_refuses_shielded_and_asep(self):
        shielded = audit_engine.AuditItem("sys:stornvme", "stornvme", "Sistema", "sys", expected_dword=0)
        asep = audit_engine.AuditItem("asep:Run:foo", "foo", "Run", "asep")
        with patch.object(audit_engine, "run_cmd_silent") as m_run:
            self.assertFalse(audit_engine.force_disable_item(shielded, {"stornvme": ("stornvme", 4, 1)}))
            self.assertFalse(audit_engine.force_disable_item(asep, {}))
            m_run.assert_not_called()

    def test_03_force_disable_service_proc_and_task(self):
        svc = audit_engine.AuditItem("sys:DiagTrack", "DiagTrack", "Telemetría", "sys", expected_dword=4)
        with (
            patch.object(audit_engine, "read_service_start", return_value=2),
            patch.object(audit_engine, "run_cmd_silent", return_value=True) as m_run,
        ):
            self.assertTrue(audit_engine.force_disable_item(svc, {"diagtrack": ("DiagTrack", 4, 100)}))
            cmds = [c.args[0] for c in m_run.call_args_list]
            self.assertIn(["sc.exe", "config", "DiagTrack", "start=", "disabled"], cmds)
            self.assertIn(["sc.exe", "stop", "DiagTrack"], cmds)

        proc = audit_engine.AuditItem("proc:widgetservice.exe", "WidgetService.exe", "Procesos / Apps", "proc")
        with (
            patch.object(audit_engine, "read_reg_value", return_value=None),
            patch.object(audit_engine, "run_cmd_silent", return_value=True) as m_run,
        ):
            self.assertTrue(audit_engine.force_disable_item(proc, {}))
            cmds = [c.args[0] for c in m_run.call_args_list]
            self.assertTrue(any(c[0] == "reg.exe" and "Debugger" in c for c in cmds))
            self.assertTrue(any(c[0] == "taskkill.exe" for c in cmds))

        task = audit_engine.AuditItem(r"task:\Microsoft\Foo", r"\Microsoft\Foo", "Tarea", "task")
        with patch.object(audit_engine, "run_cmd_silent", return_value=True) as m_run:
            self.assertFalse(audit_engine.force_disable_item(task, {}, {r"\microsoft\foo": "DIS"}))
            m_run.assert_not_called()
            self.assertTrue(audit_engine.force_disable_item(task, {}, {r"\microsoft\foo": "RDY"}))
            m_run.assert_called_once_with(["schtasks.exe", "/Change", "/TN", r"\Microsoft\Foo", "/DISABLE"])

    def test_04_filter_translations(self):
        self.assertIn("Persistentes de Windows", i18n.FILTER_EN)
        self.assertIn("Deshabilitar para siempre", i18n.FILTER_EN)
        self.assertEqual(i18n.filter_key_from_label("Windows Persistent"), "Persistentes de Windows")
        self.assertEqual(i18n.filter_key_from_label("Disabled Forever"), "Deshabilitar para siempre")


if __name__ == "__main__":
    unittest.main()
