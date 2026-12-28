import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

BASE_APP = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if BASE_APP not in sys.path:
    sys.path.insert(0, BASE_APP)

import discovery_store
import win_api


class TestDiscoveryAndShare(unittest.TestCase):
    def test_01_persistence_and_baseline_vs_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            t0 = 1700000000.0
            store = discovery_store.DiscoveryStore(tmp)
            e1, is_new1 = store.record("task:\\Lenovo\\Vantage", "\\Lenovo\\Vantage", "task", "Tarea descubierta (PC)", discovered_auto=True, now_ts=t0)
            self.assertTrue(is_new1)
            self.assertTrue(e1["baseline"])
            store.mark_baseline_complete(now_ts=t0)

            # Simular reinicio de la app 2 días después y llegada de un programa nuevo
            t2 = t0 + 86400 * 2
            store2 = discovery_store.DiscoveryStore(tmp)
            self.assertTrue(store2.baseline_done)

            # Re-registrar tarea existente NO debe alterar su first_seen_ts
            e1_again, is_new_again = store2.record("task:\\Lenovo\\Vantage", "\\Lenovo\\Vantage", "task", "Tarea descubierta (PC)", discovered_auto=True, now_ts=t2)
            self.assertFalse(is_new_again)
            self.assertEqual(e1_again["first_seen_ts"], t0)
            self.assertTrue(e1_again["baseline"])

            # Nueva tarea instalada el día X
            e2, is_new2 = store2.record("task:\\MSI\\MSI_Center_Update", "\\MSI\\MSI_Center_Update", "task", "Tarea descubierta (PC)", discovered_auto=True, now_ts=t2)
            self.assertTrue(is_new2)
            self.assertFalse(e2["baseline"])
            self.assertEqual(e2["first_seen_ts"], t2)
            store2.flush(force=True)

            # Reabrir y verificar que ambos persisten
            store3 = discovery_store.DiscoveryStore(tmp)
            auto_keys = {e["key"] for e in store3.all_discovered_auto()}
            self.assertIn("task:\\Lenovo\\Vantage", auto_keys)
            self.assertIn("task:\\MSI\\MSI_Center_Update", auto_keys)

            # Formato fijo fecha y hora (sin "Base · " ni "Hace Xm/Xh")
            lbl_base = discovery_store.format_discovery_age(e1_again, now_ts=t2 + 3600)
            lbl_new = discovery_store.format_discovery_age(e2, now_ts=t2 + 3600)
            self.assertNotIn("Base", lbl_base)
            self.assertTrue(lbl_new.startswith("NUEVO · "))
            self.assertNotIn("Hace ", lbl_base)
            self.assertNotIn("Hace ", lbl_new)
            self.assertRegex(lbl_base, r"^\d{2}/\d{2}/\d{4} \d{2}:\d{2}$")
            self.assertRegex(lbl_new, r"^NUEVO · \d{2}/\d{2}/\d{4} \d{2}:\d{2}$")

    def test_02_privacy_sanitizer(self):
        fake_tokens = ["CarlosSecretUser", "LAPTOP-PRIVADA99"]
        self.assertEqual(
            discovery_store.sanitize_identifier("CDPUserSvc_4a8b1c", fake_tokens),
            "CDPUserSvc_*",
        )
        san = discovery_store.sanitize_identifier(
            r"\Custom\CarlosSecretUser\Backup_LAPTOP-PRIVADA99_S-1-5-21-123456-7890-1001_192.168.1.55_test@mail.com",
            fake_tokens,
        )
        self.assertNotIn("CarlosSecretUser", san)
        self.assertNotIn("LAPTOP-PRIVADA99", san)
        self.assertNotIn("S-1-5-21-", san)
        self.assertNotIn("192.168.1.55", san)
        self.assertNotIn("test@mail.com", san)

        san_path = discovery_store.sanitize_identifier(r"C:\Users\Alice\AppData\Local\Tool", fake_tokens)
        self.assertNotIn("Alice", san_path)
        self.assertIn("<USER_PATH>", san_path)

    def test_03_sanitized_payload_and_github_url(self):
        items = [
            SimpleNamespace(nombre="DiagTrack", kind="sys", estado="Detenido (Deshabilitado)"),
            SimpleNamespace(nombre="MSI_Central_Service", kind="sys", estado="ACTIVO"),
            SimpleNamespace(nombre="AbsentSvc", kind="sys", estado="No instalado"),
            SimpleNamespace(nombre="\\Microsoft\\Windows\\CEIP\\Consolidator", kind="task", estado="Habilitada"),
            SimpleNamespace(nombre="\\MSI\\MSI_Center_Updater", kind="task", estado="Habilitada"),
            SimpleNamespace(nombre="\\NesasioAutoStart", kind="task", estado="Habilitada"),
        ]
        payload = discovery_store.build_sanitized_catalog_payload(
            items,
            known_service_names={"DiagTrack"},
            known_task_paths={"\\Microsoft\\Windows\\CEIP\\"},
            device_tag="MSI",
            only_new=True,
        )
        self.assertEqual(payload["services"], ["MSI_Central_Service"])
        self.assertEqual(payload["scheduled_tasks"], ["\\MSI\\MSI_Center_Updater"])
        self.assertEqual(payload["counts"], {"services": 1, "scheduled_tasks": 1})

        url, truncated, md = discovery_store.build_github_issue_url(payload)
        self.assertIn("github.com/Carloscruzvalencia/Nesasio/issues/new", url)
        self.assertFalse(truncated)
        self.assertIn("MSI_Central_Service", md)

        # Verificar truncado seguro cuando hay cientos de entradas
        big_payload = dict(payload)
        big_payload["services"] = [f"VendorServiceName_{i:04d}" for i in range(400)]
        big_payload["counts"] = {"services": 400, "scheduled_tasks": 1}
        url2, truncated2, _ = discovery_store.build_github_issue_url(big_payload)
        self.assertTrue(truncated2)
        self.assertLessEqual(len(url2), 7200)

    def test_04_live_scheduled_tasks_query(self):
        tasks = win_api.query_all_scheduled_tasks()
        self.assertIsInstance(tasks, dict)
        self.assertGreater(len(tasks), 5, "Debe enumerar tareas programadas reales de Windows")
        for k, v in list(tasks.items())[:10]:
            self.assertTrue(k.startswith("\\"))
            self.assertIn(v, ("RUN", "ENA", "DIS"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
