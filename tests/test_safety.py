"""安全护栏模块测试。"""

import os
import tempfile
import unittest
from pathlib import Path

from cleanslate.safety import assert_safe_to_shred, is_protected_path


class TestSafety(unittest.TestCase):
    def test_drive_root_is_protected(self) -> None:
        self.assertTrue(is_protected_path("C:\\"))
        self.assertTrue(is_protected_path("D:\\"))

    def test_windows_system_dirs_are_protected(self) -> None:
        win_root = os.environ.get("SystemRoot", "C:\\Windows")
        self.assertTrue(is_protected_path(win_root))
        self.assertTrue(is_protected_path(os.path.join(win_root, "System32", "notepad.exe")))
        self.assertTrue(is_protected_path("C:\\Program Files"))
        self.assertTrue(is_protected_path("D:\\System Volume Information"))
        self.assertTrue(is_protected_path(Path.home()))

    def test_user_temp_file_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "secret_doc.txt"
            sample.write_text("top secret", encoding="utf-8")
            self.assertFalse(is_protected_path(sample))
            self.assertEqual(assert_safe_to_shred(sample), sample.resolve())

    def test_assert_safe_to_shred_raises_on_protected(self) -> None:
        with self.assertRaises(ValueError):
            assert_safe_to_shred("C:\\Windows\\System32")


if __name__ == "__main__":
    unittest.main()
