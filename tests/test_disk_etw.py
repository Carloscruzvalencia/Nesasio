import os
import struct
import sys
import unittest

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import disk_etw


class TestDiskEtw(unittest.TestCase):
    def test_01_extract_drive_from_path(self):
        vol_map = [
            (r"\device\harddiskvolume10", "E:"),
            (r"\device\harddiskvolume3", "C:"),
            (r"\device\harddiskvolume1", "D:"),
        ]
        self.assertEqual(disk_etw.extract_drive_from_path(r"\Device\HarddiskVolume3\Windows\System32\x.dll", vol_map), "C:")
        self.assertEqual(disk_etw.extract_drive_from_path(r"\Device\HarddiskVolume10\Games\a.bin", vol_map), "E:")
        self.assertEqual(disk_etw.extract_drive_from_path(r"\Device\HarddiskVolume1\Data\b.log", vol_map), "D:")
        self.assertEqual(disk_etw.extract_drive_from_path(r"\??\F:\tmp\test.txt", vol_map), "F:")
        self.assertEqual(disk_etw.extract_drive_from_path(r"D:\foo\bar.dat", vol_map), "D:")
        self.assertEqual(disk_etw.extract_drive_from_path(r"\Device\NamedPipe\foo", vol_map), "")

    def test_02_live_volume_map_contains_c(self):
        if os.name != "nt":
            self.skipTest("Windows only")
        vmap = disk_etw.build_volume_drive_map()
        drives = {drv for _, drv in vmap}
        self.assertIn("C:", drives)

    def test_03_parse_and_correlate_events(self):
        vol_map = [(r"\device\harddiskvolume3", "C:"), (r"\device\harddiskvolume4", "D:")]
        mon = disk_etw.EtwDiskMonitor(vol_map=vol_map)

        # ID=10 NameCreate (FileKey=0x111 -> C:)
        name_buf = struct.pack("<Q", 0x111) + (r"\Device\HarddiskVolume3\temp\a.bin" + "\x00").encode("utf-16-le")
        self.assertTrue(mon.ingest_event(10, 0, 400, name_buf))

        # ID=12 Create V=1 (FileObject=0x222 -> D:)
        create_v1 = struct.pack("<QQIIII", 0x1, 0x222, 12, 0, 0, 0) + (r"\Device\HarddiskVolume4\out.dat" + "\x00").encode("utf-16-le")
        self.assertTrue(mon.ingest_event(12, 1, 400, create_v1))

        # ID=12 Create V=0 (FileObject=0x333 -> C:)
        create_v0 = struct.pack("<QQQIII", 0x1, 0x2, 0x333, 0, 0, 0) + (r"\Device\HarddiskVolume3\v0.dat" + "\x00").encode("utf-16-le")
        self.assertTrue(mon.ingest_event(12, 0, 400, create_v0))

        # ID=16 Write V=1 using FileObject 0x222 (D:, 2048 bytes)
        write_v1 = struct.pack("<QQQQIII", 0, 0, 0x222, 0x999, 12, 2048, 0)
        self.assertTrue(mon.ingest_event(16, 1, 400, write_v1))

        # ID=16 Write V=0 falling back to FileKey 0x111 (C:, 512 bytes)
        write_v0 = struct.pack("<QQQQQII", 0, 0, 0, 0x888, 0x111, 512, 0)
        self.assertTrue(mon.ingest_event(16, 0, 400, write_v0))

        snap = mon.snapshot()
        self.assertEqual(snap[400], {"D:": 2048, "C:": 512})

        compact, detail = disk_etw.format_drives_summary(snap[400])
        self.assertEqual(compact, "D: C:")
        self.assertIn("D:", detail)
        self.assertIn("C:", detail)

        # ID=14 Close V=1 clears FileObject 0x222; subsequent unmapped write is recorded as '?'
        close_v1 = struct.pack("<QQQI", 0, 0x222, 0x999, 12)
        self.assertTrue(mon.ingest_event(14, 1, 400, close_v1))
        write_after_close = struct.pack("<QQQQIII", 0, 0, 0x222, 0x999, 12, 1024, 0)
        self.assertTrue(mon.ingest_event(16, 1, 400, write_after_close))
        self.assertEqual(mon.snapshot()[400]["?"], 1024)
        c2, d2 = disk_etw.format_drives_summary({"?": 2048})
        self.assertEqual(c2, "?")
        self.assertIn("Sin letra", d2) if "Sin letra" in d2 else self.assertIn("sin letra", d2)


if __name__ == "__main__":
    unittest.main()
