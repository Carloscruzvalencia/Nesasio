import os
import sys
import unittest

APP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import disk_acl_guard  # noqa: E402


class TestDiskAclGuard(unittest.TestCase):
    def test_01_protected_paths(self):
        self.assertTrue(disk_acl_guard.is_protected_disk_path("C:\\"))
        self.assertTrue(disk_acl_guard.is_protected_disk_path(r"C:\Windows"))
        self.assertTrue(disk_acl_guard.is_protected_disk_path(r"C:\Windows\System32"))
        self.assertTrue(disk_acl_guard.is_protected_disk_path(r"C:\Windows\System32\drivers\stornvme.sys"))
        self.assertTrue(disk_acl_guard.is_protected_disk_path(r"C:\custom.sys"))
        self.assertFalse(disk_acl_guard.is_protected_disk_path(r"C:\Apps\demo\cache.dat"))

    def test_02_build_icacls_cmds(self):
        c_w = disk_acl_guard.build_icacls_cmd(r"C:\Apps\demo\cache.dat", "deny_write", backup_file=r"C:\bkp\prev.acl")
        self.assertIn("/save", c_w)
        self.assertIn("/deny '*S-1-1-0:(W)'", c_w)
        c_r = disk_acl_guard.build_icacls_cmd(r"C:\Apps\demo\cache.dat", "deny_read")
        self.assertIn("/deny '*S-1-1-0:(R)'", c_r)
        c_rm = disk_acl_guard.build_icacls_cmd(r"C:\Apps\demo\cache.dat", "remove_deny")
        self.assertIn("/remove:d '*S-1-1-0'", c_rm)
        self.assertEqual(disk_acl_guard.build_icacls_cmd(r"C:\Apps\x", "bad_mode"), "")


if __name__ == "__main__":
    unittest.main()
