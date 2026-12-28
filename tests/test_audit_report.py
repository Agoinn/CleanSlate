"""防篡改审计证书导出测试。"""

import json
import tempfile
import unittest
from pathlib import Path

from cleanslate.audit_report import ErasureReport
from cleanslate.disk_info import DriveInfo


class TestAuditReport(unittest.TestCase):
    def test_export_json_markdown_html_and_sha256_integrity(self) -> None:
        drives = [
            DriveInfo(
                letter="C",
                mount_point="C:\\",
                label="Windows-SSD",
                filesystem="NTFS",
                total_bytes=200 * 1024**3,
                free_bytes=50 * 1024**3,
                is_system=True,
                media_type="SSD",
                bus_type="NVMe",
                bitlocker_status="On",
                disk_model="Samsung SSD 980 PRO",
                serial_number="SN12345678",
            )
        ]
        report = ErasureReport()
        report.add_entry(
            category="空闲空间防恢复擦除",
            target="C: (SSD/NVMe)",
            method="zero",
            success=True,
            bytes_processed=10 * 1024**3,
            verified=True,
            summary="擦除完成",
            details=["已执行 SSD TRIM"],
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            jp = report.export_json(tmp / "cert.json", drives)
            mp = report.export_markdown(tmp / "cert.md", drives)
            hp = report.export_html(tmp / "cert.html", drives)

            data = json.loads(jp.read_text(encoding="utf-8"))
            self.assertIn("integrity_sha256", data)
            self.assertEqual(len(data["integrity_sha256"]), 64)
            self.assertEqual(
                data["integrity_sha256"],
                report.compute_sha256(data["payload"]),
            )
            # 验证篡改检测：改动负载后 SHA-256 必须不再匹配
            data["payload"]["hostname"] = "tampered-host"
            self.assertNotEqual(
                data["integrity_sha256"],
                report.compute_sha256(data["payload"]),
            )

            md_text = mp.read_text(encoding="utf-8")
            self.assertIn("Samsung SSD 980 PRO", md_text)
            self.assertIn(data["integrity_sha256"], md_text)

            html_text = hp.read_text(encoding="utf-8")
            self.assertIn("SN12345678", html_text)
            self.assertIn("已抽样回读验证", html_text)


if __name__ == "__main__":
    unittest.main()
