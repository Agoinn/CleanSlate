"""隐私扫描器测试。"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cleanslate.privacy_scanner import scan_privacy_items


class TestPrivacyScanner(unittest.TestCase):
    def test_scan_privacy_items_flags_sensitive_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            local_app = tmp_path / "AppData" / "Local"
            roaming_app = tmp_path / "AppData" / "Roaming"
            temp_dir = local_app / "Temp"

            (tmp_path / ".ssh").mkdir(parents=True)
            (tmp_path / ".ssh" / "id_rsa").write_text("PRIVATE KEY", encoding="utf-8")

            (tmp_path / "Documents" / "WeChat Files").mkdir(parents=True)
            (tmp_path / "Documents" / "WeChat Files" / "msg.db").write_bytes(b"\x01" * 1024)

            (tmp_path / "Desktop").mkdir(parents=True)
            (tmp_path / "Desktop" / "report.docx").write_bytes(b"\x02" * 512)

            temp_dir.mkdir(parents=True)
            (temp_dir / "cache.tmp").write_bytes(b"\x03" * 256)

            env_patch = {
                "LOCALAPPDATA": str(local_app),
                "APPDATA": str(roaming_app),
                "TEMP": str(temp_dir),
            }
            with patch.dict(os.environ, env_patch, clear=False):
                items = {it.item_id: it for it in scan_privacy_items(home_dir=tmp_path)}

            self.assertIn("cred_ssh", items)
            self.assertTrue(items["cred_ssh"].default_selected)
            self.assertEqual(items["cred_ssh"].file_count, 1)

            self.assertIn("im_wechat", items)
            self.assertFalse(items["im_wechat"].default_selected)
            self.assertTrue(items["im_wechat"].requires_backup_warning)

            self.assertIn("user_desktop_docs", items)
            self.assertFalse(items["user_desktop_docs"].default_selected)

            self.assertIn("win_temp", items)
            self.assertEqual(items["win_temp"].size_bytes, 256)


if __name__ == "__main__":
    unittest.main()
