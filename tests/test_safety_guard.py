import json
import os
import sys
import tempfile
import unittest

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import i18n  # noqa: E402
import safety_guard  # noqa: E402


class TestSafetyGuard(unittest.TestCase):
    def tearDown(self):
        i18n.set_lang("es")

    def test_01_confirmation_token_validation(self):
        i18n.set_lang("es")
        self.assertEqual(safety_guard.confirmation_keyword(), "CONFIRMAR")
        self.assertTrue(safety_guard.validate_confirmation_token("confirmar"))
        self.assertTrue(safety_guard.validate_confirmation_token("  CONFIRMAR  "))
        self.assertFalse(safety_guard.validate_confirmation_token("si"))
        self.assertFalse(safety_guard.validate_confirmation_token(""))
        self.assertFalse(safety_guard.validate_confirmation_token("CONFIRM"))

        i18n.set_lang("en")
        self.assertEqual(safety_guard.confirmation_keyword(), "CONFIRM")
        self.assertTrue(safety_guard.validate_confirmation_token("confirm"))
        self.assertFalse(safety_guard.validate_confirmation_token("CONFIRMAR"))

    def test_02_input_validation_guards(self):
        self.assertTrue(safety_guard.is_safe_service_name("DiagTrack"))
        self.assertTrue(safety_guard.is_safe_service_name("dmwappushservice"))
        self.assertFalse(safety_guard.is_safe_service_name(""))
        self.assertFalse(safety_guard.is_safe_service_name("svc; calc.exe"))
        self.assertFalse(safety_guard.is_safe_service_name("svc*"))
        self.assertFalse(safety_guard.is_safe_service_name("..\\bad"))

        self.assertTrue(safety_guard.is_safe_reg_path("HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy"))
        self.assertTrue(safety_guard.is_safe_reg_path("HKCU\\SOFTWARE\\Test"))
        self.assertFalse(safety_guard.is_safe_reg_path("HKCR\\CLSID\\foo"))
        self.assertFalse(safety_guard.is_safe_reg_path("HKLM\\SYSTEM\\bad;rm"))
        self.assertFalse(safety_guard.is_safe_reg_path("HKLM\\SYSTEM\\bad'quote"))

    def test_03_backup_dir_snippet_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            bkp_dir = safety_guard.prepare_backup_dir(tmp, "delete batch!")
            self.assertTrue(os.path.isdir(bkp_dir))
            self.assertIn("backups", bkp_dir)

            snippet = safety_guard.build_backup_ps_snippet(
                bkp_dir,
                service_names=["FakeSvc", "bad;svc"],
                reg_keys=["HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy", "HKCR\\IgnoreMe"],
            )
            self.assertIn("reg.exe export", snippet)
            self.assertIn("FakeSvc", snippet)
            self.assertNotIn("bad;svc", snippet)
            self.assertNotIn("IgnoreMe", snippet)

            res = safety_guard.create_system_backup(
                tmp,
                "unit_test",
                service_names=["NesasioNonExistentSvc_TestOnly"],
                reg_keys=[],
            )
            self.assertTrue(os.path.isfile(res["manifest_path"]))
            with open(res["manifest_path"], encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["action"], "unit_test")
            self.assertIn("restore_hint", data)

    def test_04_local_audit_trail_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = safety_guard.record_audit_event(
                "terms_accepted_clickwrap",
                target="terms_accepted_v5",
                detail="18+ advanced user",
                outcome="accepted",
                base_dir=tmp,
            )
            self.assertTrue(os.path.isfile(log_path))
            self.assertTrue(log_path.endswith(os.path.join("logs", "audit_trail.jsonl")))
            with open(log_path, encoding="utf-8") as fh:
                lines = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertGreaterEqual(len(lines), 1)
            entry = lines[0]
            for key in ("ts_utc", "ts_local", "app_version", "os_version", "python_version", "event", "outcome"):
                self.assertIn(key, entry)
            self.assertEqual(entry["event"], "terms_accepted_clickwrap")
            self.assertEqual(entry["outcome"], "accepted")

    def test_05_os_compatibility_check(self):
        ok, _, _ = safety_guard.check_os_compatibility(os_name="nt", win_ver=(10, 0, 26100), machine="AMD64", py_ver=(3, 11))
        self.assertTrue(ok)
        ok_old_win, es_msg, en_msg = safety_guard.check_os_compatibility(os_name="nt", win_ver=(6, 1, 7601), machine="AMD64", py_ver=(3, 11))
        self.assertFalse(ok_old_win)
        self.assertIn("Windows", es_msg)
        self.assertIn("Windows", en_msg)
        ok_linux, _, _ = safety_guard.check_os_compatibility(os_name="posix", win_ver=(10, 0, 26100), machine="x86_64", py_ver=(3, 11))
        self.assertFalse(ok_linux)
        ok_32, _, _ = safety_guard.check_os_compatibility(os_name="nt", win_ver=(10, 0, 26100), machine="x86", py_ver=(3, 11))
        self.assertFalse(ok_32)
        ok_py, _, _ = safety_guard.check_os_compatibility(os_name="nt", win_ver=(10, 0, 26100), machine="AMD64", py_ver=(3, 9))
        self.assertFalse(ok_py)


if __name__ == "__main__":
    unittest.main()
