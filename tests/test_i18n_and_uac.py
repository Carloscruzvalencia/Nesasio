import os
import sys
import unittest
from unittest.mock import patch

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import i18n  # noqa: E402
import panels  # noqa: E402
import win_api  # noqa: E402


class TestI18nAndUac(unittest.TestCase):
    def tearDown(self):
        i18n.set_lang("es")

    def test_01_env_override_and_tr(self):
        with patch.dict(os.environ, {"NESASIO_LANG": "en-US"}):
            self.assertEqual(i18n.detect_system_lang(), "en")
        with patch.dict(os.environ, {"NESASIO_LANG": "es_ES"}):
            self.assertEqual(i18n.detect_system_lang(), "es")

        i18n.set_lang("en")
        self.assertEqual(i18n.tr("Hola", "Hello"), "Hello")
        self.assertEqual(i18n.filter_label("Blindados [SYSTEM]"), "Shielded [SYSTEM]")
        self.assertEqual(i18n.filter_key_from_label("Shielded [SYSTEM]"), "Blindados [SYSTEM]")

        i18n.set_lang("es")
        self.assertEqual(i18n.tr("Hola", "Hello"), "Hola")
        self.assertEqual(i18n.filter_label("Blindados [SYSTEM]"), "Blindados [SYSTEM]")

    def test_02_localize_eula_and_terms_text(self):
        sample = "# Title\n\n## Español\nTexto ES\n\n---\n\n## English\nText EN\n"
        i18n.set_lang("es")
        es_out = i18n.localize_eula_section(sample)
        self.assertIn("Texto ES", es_out)
        self.assertNotIn("Text EN", es_out)

        i18n.set_lang("en")
        en_out = i18n.localize_eula_section(sample)
        self.assertIn("Text EN", en_out)
        self.assertNotIn("Texto ES", en_out)

        terms_en = panels._load_terms_text(APP_DIR)
        self.assertIn("Privacy & Honesty Pledge", terms_en)
        self.assertIn("English", terms_en)

    def test_03_require_admin_strict_uac(self):
        # Non-admin + UAC cancelled (rc=5) must return False (NEVER run without admin!)
        env = dict(os.environ)
        env.pop("NESASIO_NO_ELEVATE", None)
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(win_api, "is_admin", return_value=False),
            patch.object(win_api.shell32, "ShellExecuteW", return_value=5),
            patch("tkinter.Tk"),
            patch("tkinter.messagebox.showerror") as mock_err,
        ):
            allowed = win_api.require_admin_or_relaunch(__file__)
        self.assertFalse(allowed)
        self.assertTrue(mock_err.called)

        # Non-admin + UAC accepted (rc=42) returns False so original process exits
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(win_api, "is_admin", return_value=False),
            patch.object(win_api.shell32, "ShellExecuteW", return_value=42),
        ):
            self.assertFalse(win_api.require_admin_or_relaunch(__file__))

        # Admin returns True
        with (
            patch.object(win_api, "is_admin", return_value=True),
            patch.object(win_api, "enable_debug_privilege") as mock_dbg,
        ):
            self.assertTrue(win_api.require_admin_or_relaunch(__file__))
            self.assertTrue(mock_dbg.called)


if __name__ == "__main__":
    unittest.main()
