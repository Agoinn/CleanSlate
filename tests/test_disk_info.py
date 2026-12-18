"""磁盘信息与格式化模块测试。"""

import os
import unittest

from cleanslate.disk_info import format_bytes, list_drives


class TestDiskInfo(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1536), "1.50 KB")
        self.assertEqual(format_bytes(2 * 1024**3), "2.00 GB")

    def test_list_drives_on_windows(self) -> None:
        if os.name != "nt":
            return
        drives = list_drives()
        self.assertGreaterEqual(len(drives), 1)
        self.assertTrue(any(d.is_system for d in drives))
        for d in drives:
            self.assertGreaterEqual(d.total_bytes, d.free_bytes)
            self.assertGreaterEqual(d.free_bytes, 0)


if __name__ == "__main__":
    unittest.main()
