import os
import sys
import tempfile
import threading
import unittest

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine  # noqa: E402
import brute_discovery  # noqa: E402
import discovery_store  # noqa: E402


class TestBruteDiscovery(unittest.TestCase):
    def test_01_live_registry_and_asep_scanners(self):
        reg_svcs = brute_discovery.scan_registry_services()
        self.assertGreater(len(reg_svcs), 100)
        self.assertIn("stornvme", reg_svcs)

        aseps = brute_discovery.scan_ifeo_and_system_aseps()
        names = {a["nombre"] for a in aseps}
        self.assertTrue(any("Winlogon" in n for n in names))
        self.assertTrue(any("BootExecute" in n for n in names))

        tc = brute_discovery.scan_taskcache_tree()
        self.assertIsInstance(tc, dict)

    def test_02_discover_brute_force_flags_hidden_and_shields_asep(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = discovery_store.DiscoveryStore(tmp)
            items = []
            lock = threading.RLock()
            svcs = {"normsvc": ("NormSvc", 4, 100)}
            all_tasks = {"\\Normal\\Task": "RDY"}
            fake_sweep = {
                "reg_services": {
                    "normsvc": {"name": "NormSvc", "type": 16, "start": 2, "image_path": r"C:\norm.exe", "display_name": "Norm"},
                    "hiddensvc": {"name": "HiddenSvc", "type": 16, "start": 2, "image_path": r"C:\evil.exe", "display_name": "Hidden"},
                    "stoppeddrv": {"name": "StoppedDrv", "type": 1, "start": 3, "image_path": r"System32\drivers\stopped.sys", "display_name": "StoppedDrv"},
                },
                "taskcache": {
                    "\\hidden\\tarrasktask": {"path": "\\Hidden\\TarraskTask", "id": "{1234}", "missing_sd": True},
                    "\\normal\\task": {"path": "\\Normal\\Task", "id": "{5678}", "missing_sd": False},
                },
                "task_files": {"\\Orphan\\XmlTask", "\\Normal\\Task"},
                "aseps": [
                    {
                        "key": "asep:winlogon:Shell",
                        "nombre": "Winlogon\\Shell",
                        "categoria": "Arranque [SYSTEM]",
                        "kind": "asep",
                        "extra_path": r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                        "detail": "explorer.exe",
                        "shield_critical": True,
                    },
                    {
                        "key": "asep:wmi:CommandLineEventConsumer:TestWmi",
                        "nombre": "WMI: TestWmi (CommandLineEventConsumer)",
                        "categoria": "Persistencia / WMI",
                        "kind": "asep",
                        "extra_path": r"root\subscription",
                        "detail": "powershell.exe -c whoami",
                        "shield_critical": False,
                    },
                ],
            }
            counts = audit_engine.discover_brute_force(items, lock, store, svcs, all_tasks, include_wmi=False, sweep_result=fake_sweep)
            self.assertEqual(counts["hidden_svcs"], 2)
            self.assertEqual(counts["hidden_tasks"], 2)
            self.assertEqual(counts["aseps"], 2)

            by_name = {it.nombre: it for it in items}
            self.assertIn("HiddenSvc", by_name)
            self.assertIn("oculto", by_name["HiddenSvc"].categoria.lower())
            self.assertIn("StoppedDrv", by_name)
            self.assertTrue(audit_engine.is_item_shielded(by_name["StoppedDrv"]))
            self.assertIn("\\Hidden\\TarraskTask", by_name)
            self.assertIn("sin SD", by_name["\\Hidden\\TarraskTask"].categoria)
            self.assertIn("\\Orphan\\XmlTask", by_name)

            # Winlogon is [SYSTEM] shielded
            self.assertTrue(audit_engine.is_item_shielded(by_name["Winlogon\\Shell"]))
            # ALL asep items are read-only (no destructive commands)
            wmi_it = by_name["WMI: TestWmi (CommandLineEventConsumer)"]
            self.assertIsNone(audit_engine.build_disable_cmd(wmi_it))
            self.assertIsNone(audit_engine.build_delete_cmd(wmi_it))
            self.assertIsNone(audit_engine.build_stop_cmd(wmi_it))
            self.assertFalse(audit_engine.neutralize_item(wmi_it, svcs))
            self.assertFalse(audit_engine.force_stop_item(wmi_it, svcs, {}))


if __name__ == "__main__":
    unittest.main()
