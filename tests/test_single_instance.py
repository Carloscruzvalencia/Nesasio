import os
import sys
import threading
import unittest
import uuid

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from single_instance import SingleInstanceGuard, try_activate_existing


class TestSingleInstance(unittest.TestCase):
    def test_01_mutex_blocks_duplicate_and_signals_first(self):
        if os.name != "nt":
            self.skipTest("Windows only")
        tag = uuid.uuid4().hex[:10]
        m_name = rf"Local\NesasioTestMutex_{tag}"
        e_name = rf"Local\NesasioTestEvent_{tag}"

        g1 = SingleInstanceGuard(m_name, e_name)
        g2 = SingleInstanceGuard(m_name, e_name)
        woke = threading.Event()
        try:
            self.assertTrue(g1.acquire())
            g1.start_activation_listener(woke.set)

            # Second instance cannot acquire and signals first instance
            self.assertFalse(g2.acquire())
            self.assertTrue(woke.wait(timeout=2.0))

            # Helper also detects and signals
            woke.clear()
            self.assertTrue(try_activate_existing(m_name, e_name))
            self.assertTrue(woke.wait(timeout=2.0))
        finally:
            g2.close()
            g1.close()

        # After closing, a new instance can acquire cleanly
        g3 = SingleInstanceGuard(m_name, e_name)
        try:
            self.assertTrue(g3.acquire())
        finally:
            g3.close()


if __name__ == "__main__":
    unittest.main()
