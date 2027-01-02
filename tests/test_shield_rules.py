import os
import sys
import tempfile
import threading
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import audit_engine  # noqa: E402
import catalogs  # noqa: E402
import discovery_store  # noqa: E402
import shield_rules  # noqa: E402


class TestShieldRules(unittest.TestCase):
    def test_01_keyword_substrings_and_tokens(self):
        for name in (
            "diskch34.etc",
            "RamDiskDrv",
            "my_ram_helper",
            "stornvme",
            "iaStorVD",
            "nvme_ctl_1",
            "custom_bus_1",
            "partmgr",
            "volmgrx",
            "acpiex",
            "usbxhci",
            "nvlddmkm",
            "boot_guard",
        ):
            info = shield_rules.evaluate_shield(name, "sys", core_services=catalogs.CORE_WINDOWS_SERVICES)
            self.assertIsNotNone(info, f"Expected '{name}' to be shielded")
            self.assertTrue(info["shielded"])
            self.assertEqual(info["badge"], "SYSTEM")
            self.assertTrue(info["reason"])

        for safe_name in ("DiagTrack", "ProgramUpdater", "TelegramSvc", "MyCustomAppSvc"):
            info = shield_rules.evaluate_shield(safe_name, "sys", core_services=catalogs.CORE_WINDOWS_SERVICES)
            self.assertIsNone(info, f"Unexpected false positive on '{safe_name}': {info}")

    def test_02_driver_type_boot_start_and_sys_image_protection(self):
        # Unknown name, but KernelDriver (Type=1)
        info_drv = shield_rules.evaluate_shield("xyz123", "sys", svc_type=1, svc_start=3)
        self.assertIsNotNone(info_drv)
        self.assertTrue(any("KernelDriver" in t for t in info_drv["triggers"]))

        # Unknown name, FileSystemDriver (Type=2)
        info_fs = shield_rules.evaluate_shield("abc987", "sys", svc_type=2, svc_start=3)
        self.assertIsNotNone(info_fs)
        self.assertTrue(any("FileSystemDriver" in t for t in info_fs["triggers"]))

        # Unknown name, Boot-Start (Start=0)
        info_boot = shield_rules.evaluate_shield("foo777", "sys", svc_type=16, svc_start=0)
        self.assertIsNotNone(info_boot)
        self.assertTrue(any("Boot (0)" in t for t in info_boot["triggers"]))

        # Unknown name, .sys ImagePath
        info_sys = shield_rules.evaluate_shield(
            "bar888", "sys", svc_type=16, svc_start=3, image_path=r"C:\Windows\System32\drivers\custom.sys"
        )
        self.assertIsNotNone(info_sys)
        self.assertTrue(any(".sys" in t for t in info_sys["triggers"]))

    def test_03_defense_in_depth_blocks_all_actions(self):
        it = audit_engine.AuditItem("sys:diskch34.etc", "diskch34.etc", "Detectado activo (PC)", "sys", expected_dword=4)
        self.assertTrue(audit_engine.is_item_shielded(it))
        self.assertIsNone(audit_engine.build_disable_cmd(it))
        self.assertIsNone(audit_engine.build_enable_cmd(it))
        self.assertIsNone(audit_engine.build_stop_cmd(it))
        self.assertIsNone(audit_engine.build_delete_cmd(it))
        self.assertIsNotNone(audit_engine.build_disable_cmd(it, allow_override=True))
        self.assertIsNotNone(audit_engine.build_stop_cmd(it, allow_override=True))
        self.assertIsNotNone(audit_engine.build_delete_cmd(it, allow_override=True))
        self.assertIsNotNone(audit_engine.build_enable_cmd(it, allow_override=True))
        svcs = {"diskch34.etc": ("diskch34.etc", 4, 100)}
        self.assertFalse(audit_engine.neutralize_item(it, svcs))
        self.assertFalse(audit_engine.force_stop_item(it, svcs, {}))

        # Non-shielded normal service still produces commands
        normal = audit_engine.AuditItem("sys:DiagTrack", "DiagTrack", "Telemetría", "sys", expected_dword=4)
        self.assertFalse(audit_engine.is_item_shielded(normal))
        self.assertIsNotNone(audit_engine.build_disable_cmd(normal))
        self.assertIsNotNone(audit_engine.build_stop_cmd(normal))
        self.assertIsNotNone(audit_engine.build_delete_cmd(normal))
        self.assertIsNotNone(audit_engine.build_enable_cmd(normal))

    def test_04_discovery_keeps_drivers_visible_and_shielded(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = discovery_store.DiscoveryStore(tmp)
            items = []
            lock = threading.RLock()
            svcs = {
                "stornvme": ("stornvme", 4, 0),
                "fakenormal": ("FakeNormal", 4, 1234),
            }

            def _fake_meta(name):
                if name == "stornvme":
                    return 1, 0, r"System32\drivers\stornvme.sys", "Standard NVM Express Controller"
                return 16, 2, r"C:\Apps\fakenormal.exe", "Fake Normal Service"

            with patch.object(audit_engine, "get_service_metadata", side_effect=_fake_meta):
                added_svcs, _ = audit_engine.discover_and_persist_items(items, lock, store, svcs, {})
            self.assertEqual(added_svcs, 2)
            by_name = {it.nombre: it for it in items}
            self.assertIn("stornvme", by_name)
            self.assertIn("FakeNormal", by_name)
            self.assertTrue(audit_engine.is_item_shielded(by_name["stornvme"]))
            self.assertEqual(by_name["stornvme"].expected_dword, 0)
            self.assertIn("SYSTEM BLINDADO", by_name["stornvme"].impacto)
            self.assertFalse(audit_engine.is_item_shielded(by_name["FakeNormal"]))

    def test_05_system_shield_png_and_treeview_column(self):
        png = shield_rules.build_system_shield_png_bytes()
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        root = tk.Tk()
        root.withdraw()
        try:
            icon = tk.PhotoImage(data=shield_rules.build_system_shield_png_b64())
            self.assertEqual(icon.width(), 68)
            self.assertEqual(icon.height(), 20)
            tv = ttk.Treeview(root, columns=("nombre",), show="tree headings")
            tv.insert("", "end", iid="drv1", text="", image=icon, values=("stornvme",))
            tv.insert("", "end", iid="ok1", text="", image="", values=("DiagTrack",))
            self.assertEqual(len(tv.get_children()), 2)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
