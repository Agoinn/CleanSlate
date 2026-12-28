"""核心擦除引擎测试（包含文件粉碎、MFT 刷写、空闲空间覆写与取消清理）。"""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import unittest
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

from cleanslate.wipe_engine import (
    WipeCancelledError,
    WipeMethod,
    enumerate_ntfs_streams,
    is_multipass_ssd_warning,
    scrub_mft_entries,
    shred_file,
    shred_paths,
    wipe_free_space,
)

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


class TestWipeEngine(unittest.TestCase):
    def test_shred_file_overwrites_and_removes_readonly(self) -> None:
        for method in (
            WipeMethod.ZERO,
            WipeMethod.RANDOM,
            WipeMethod.DOD_3PASS,
            WipeMethod.SCHNEIER_7PASS,
        ):
            with self.subTest(method=method):
                with tempfile.TemporaryDirectory() as td:
                    tmp_path = Path(td)
                    secret = tmp_path / "private_notes.txt"
                    payload = b"SensitivePassword12345!" * 200
                    secret.write_bytes(payload)
                    os.chmod(secret, stat.S_IREAD)

                    progress_events = []
                    size = shred_file(
                        secret,
                        method=method,
                        progress_cb=progress_events.append,
                        total_batch_bytes=len(payload),
                    )

                    self.assertEqual(size, len(payload))
                    self.assertFalse(secret.exists())
                    self.assertEqual(list(tmp_path.iterdir()), [])
                    self.assertGreaterEqual(len(progress_events), 1)

    def test_shred_paths_recursive_directory_and_safety_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            sub = tmp_path / "folder_a" / "nested"
            sub.mkdir(parents=True)
            f1 = tmp_path / "folder_a" / "a.bin"
            f2 = sub / "b.bin"
            f1.write_bytes(b"A" * 4096)
            f2.write_bytes(b"B" * 8192)

            res = shred_paths([tmp_path / "folder_a"], method=WipeMethod.RANDOM)
            self.assertTrue(res.success)
            self.assertFalse((tmp_path / "folder_a").exists())

            blocked = shred_paths(["C:\\Windows"], method=WipeMethod.ZERO)
            self.assertFalse(blocked.success)
            self.assertIn("安全拦截", blocked.summary)

    def test_scrub_mft_entries_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            count = scrub_mft_entries(tmp_path, max_files=50)
            self.assertEqual(count, 50)
            self.assertFalse((tmp_path / "mft_scrub").exists())

    def test_wipe_free_space_controlled_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            fake_free = 10 * 1024 * 1024
            reserve = 2 * 1024 * 1024

            with patch(
                "cleanslate.wipe_engine.shutil.disk_usage",
                return_value=_DiskUsage(100 * 1024 * 1024, 90 * 1024 * 1024, fake_free),
            ):
                progress_events = []
                res = wipe_free_space(
                    tmp_path,
                    method=WipeMethod.ZERO,
                    is_system_drive=False,
                    is_ssd=False,
                    scrub_mft=True,
                    mft_file_limit=25,
                    reserve_bytes=reserve,
                    progress_cb=progress_events.append,
                )

            self.assertTrue(res.success)
            self.assertTrue(res.verified)
            self.assertEqual(res.mft_scrubbed, 25)
            self.assertEqual(list(tmp_path.iterdir()), [])
            self.assertTrue(any(p.percent == 100.0 for p in progress_events))

    def test_wipe_free_space_cancellation_cleans_staging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            fake_free = 30 * 1024 * 1024
            reserve = 2 * 1024 * 1024
            cancel_evt = threading.Event()

            def _cancel_after_first(_prog) -> None:
                cancel_evt.set()

            with patch(
                "cleanslate.wipe_engine.shutil.disk_usage",
                return_value=_DiskUsage(100 * 1024 * 1024, 70 * 1024 * 1024, fake_free),
            ):
                with self.assertRaises(WipeCancelledError):
                    wipe_free_space(
                        tmp_path,
                        method=WipeMethod.RANDOM,
                        is_system_drive=False,
                        is_ssd=False,
                        scrub_mft=False,
                        reserve_bytes=reserve,
                        cancel_event=cancel_evt,
                        progress_cb=_cancel_after_first,
                    )

            self.assertEqual(list(tmp_path.iterdir()), [])

    def test_ssd_multipass_warning_and_ntfs_ads_shred(self) -> None:
        self.assertIsNone(is_multipass_ssd_warning(True, WipeMethod.ZERO))
        self.assertIsNotNone(is_multipass_ssd_warning(True, WipeMethod.DOD_3PASS))
        self.assertIsNotNone(is_multipass_ssd_warning(True, WipeMethod.SCHNEIER_7PASS))
        self.assertIsNone(is_multipass_ssd_warning(False, WipeMethod.SCHNEIER_7PASS))

        if os.name != "nt":
            return
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            fp = tmp_path / "downloaded.txt"
            fp.write_text("main payload", encoding="utf-8")
            ads = Path(f"{fp}:Zone.Identifier")
            try:
                ads.write_text("[ZoneTransfer]\nZoneId=3\n", encoding="utf-8")
            except OSError:
                return
            streams = enumerate_ntfs_streams(fp)
            self.assertTrue(any("Zone.Identifier" in s for s in streams))
            shred_file(fp, method=WipeMethod.ZERO)
            self.assertFalse(fp.exists())


if __name__ == "__main__":
    unittest.main()
