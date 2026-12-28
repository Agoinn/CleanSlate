"""防篡改数据擦除审计证书与报告导出模块（HTML / Markdown / JSON）。

参考 PowerWipe 与 ShredOS 的审计证书设计，包含：
- 设备硬件信息（主机名、系统版本、磁盘型号、序列号、SSD/HDD 介质）
- 执行的操作摘要、覆写算法、字节数、MFT 刷写、TRIM 状态与样本回读校验状态
- SHA-256 防篡改摘要指纹（便于二手交易、企业 IT 资产交接核验）
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import platform
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from . import __app_name__, __version__
from .disk_info import DriveInfo, format_bytes
from .safety import is_admin


@dataclass(slots=True)
class ErasureActionEntry:
    """单条已执行的擦除/加固动作记录（不包含被删敏感文件路径，防止报告自身泄密）。"""

    timestamp_local: str
    category: str
    target: str
    method: str
    success: bool
    bytes_processed: int = 0
    files_processed: int = 0
    verified: bool = False
    summary: str = ""
    details: list[str] = field(default_factory=list)


class ErasureReport:
    """会话级防篡改擦除审计报告构建器。"""

    def __init__(self) -> None:
        self.created_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.created_at_local = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.hostname = socket.gethostname()
        self.os_info = f"{platform.system()} {platform.release()} ({platform.version()})"
        self.admin_mode = is_admin()
        self.entries: list[ErasureActionEntry] = []

    def add_entry(
        self,
        category: str,
        target: str,
        method: str,
        success: bool,
        bytes_processed: int = 0,
        files_processed: int = 0,
        verified: bool = False,
        summary: str = "",
        details: Iterable[str] = (),
    ) -> None:
        self.entries.append(
            ErasureActionEntry(
                timestamp_local=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                category=category,
                target=target,
                method=method,
                success=success,
                bytes_processed=bytes_processed,
                files_processed=files_processed,
                verified=verified,
                summary=summary,
                details=list(details),
            )
        )

    def build_payload(self, drives: Iterable[DriveInfo] = ()) -> dict:
        drive_rows = [
            {
                "letter": d.letter,
                "label": d.label,
                "filesystem": d.filesystem,
                "media_type": d.media_type,
                "bus_type": d.bus_type,
                "model": d.disk_model,
                "serial_number": d.serial_number,
                "total_bytes": d.total_bytes,
                "free_bytes": d.free_bytes,
                "bitlocker_status": d.bitlocker_status,
            }
            for d in drives
        ]
        return {
            "tool": f"{__app_name__} v{__version__}",
            "created_at_utc": self.created_at_utc,
            "created_at_local": self.created_at_local,
            "hostname": self.hostname,
            "os_info": self.os_info,
            "admin_privileges": self.admin_mode,
            "drives": drive_rows,
            "actions": [asdict(e) for e in self.entries],
        }

    def compute_sha256(self, payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def export_json(self, out_path: str | os.PathLike[str], drives: Iterable[DriveInfo] = ()) -> Path:
        payload = self.build_payload(drives)
        digest = self.compute_sha256(payload)
        envelope = {"payload": payload, "integrity_sha256": digest}
        p = Path(out_path)
        p.write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
        return p

    def export_markdown(
        self, out_path: str | os.PathLike[str], drives: Iterable[DriveInfo] = ()
    ) -> Path:
        payload = self.build_payload(drives)
        digest = self.compute_sha256(payload)
        lines = [
            f"# {__app_name__} 数据防恢复擦除审计证书",
            "",
            f"- **生成时间**: {payload['created_at_local']} (UTC: {payload['created_at_utc']})",
            f"- **主机名称**: `{payload['hostname']}`",
            f"- **操作系统**: {payload['os_info']}",
            f"- **管理员权限**: {'是' if payload['admin_privileges'] else '否'}",
            f"- **防篡改指纹 (SHA-256)**: `{digest}`",
            "",
            "## 硬件磁盘快照",
            "",
            "| 盘符 | 型号 | 序列号 | 介质/总线 | 文件系统 | 容量 | BitLocker |",
            "|---|---|---|---|---|---|---|",
        ]
        for d in payload["drives"]:
            lines.append(
                f"| {d['letter']}: | {d['model']} | `{d['serial_number']}` | "
                f"{d['media_type']} / {d['bus_type']} | {d['filesystem']} | "
                f"{format_bytes(d['total_bytes'])} | {d['bitlocker_status']} |"
            )

        lines.extend(["", "## 本次擦除与防恢复执行记录", ""])
        if not payload["actions"]:
            lines.append("_本次会话暂未执行擦除操作。_")
        else:
            for idx, act in enumerate(payload["actions"], start=1):
                status = "成功" if act["success"] else "存在警告/部分跳过"
                ver = "已抽样校验" if act["verified"] else "未校验/不适用"
                lines.append(
                    f"### {idx}. [{act['category']}] {act['target']} — {status}"
                )
                lines.append(f"- 时间: {act['timestamp_local']}")
                lines.append(f"- 算法/策略: {act['method']} | 校验: {ver}")
                if act["bytes_processed"] > 0:
                    lines.append(f"- 覆写数据量: {format_bytes(act['bytes_processed'])}")
                if act["files_processed"] > 0:
                    lines.append(f"- 处理文件数: {act['files_processed']}")
                if act["summary"]:
                    lines.append(f"- 摘要: {act['summary']}")
                for det in act["details"]:
                    lines.append(f"  - {det}")
                lines.append("")

        p = Path(out_path)
        p.write_text("\n".join(lines), encoding="utf-8")
        return p

    def export_html(self, out_path: str | os.PathLike[str], drives: Iterable[DriveInfo] = ()) -> Path:
        payload = self.build_payload(drives)
        digest = self.compute_sha256(payload)
        esc = html.escape

        drive_trs = "\n".join(
            f"<tr><td><strong>{esc(d['letter'])}:</strong></td>"
            f"<td>{esc(d['model'])}</td>"
            f"<td><code>{esc(d['serial_number'])}</code></td>"
            f"<td>{esc(d['media_type'])} / {esc(d['bus_type'])}</td>"
            f"<td>{esc(d['filesystem'])}</td>"
            f"<td>{esc(format_bytes(d['total_bytes']))}</td>"
            f"<td>{esc(d['bitlocker_status'])}</td></tr>"
            for d in payload["drives"]
        )

        action_cards = []
        for idx, act in enumerate(payload["actions"], start=1):
            badge_cls = "ok" if act["success"] else "warn"
            badge_txt = "PASS" if act["success"] else "WARN"
            det_lis = "".join(f"<li>{esc(det)}</li>" for det in act["details"])
            extra = (
                f"<p><strong>数据量：</strong>{esc(format_bytes(act['bytes_processed']))}</p>"
                if act["bytes_processed"] > 0
                else ""
            )
            action_cards.append(
                f"""<div class="action">
                  <div class="act-head">
                    <span>#{idx} [{esc(act['category'])}] {esc(act['target'])}</span>
                    <span class="badge {badge_cls}">{badge_txt}</span>
                  </div>
                  <p><strong>时间：</strong>{esc(act['timestamp_local'])} &nbsp;|&nbsp;
                     <strong>策略：</strong>{esc(act['method'])} &nbsp;|&nbsp;
                     <strong>校验：</strong>{'已抽样回读验证' if act['verified'] else '—'}</p>
                  {extra}
                  <p><strong>摘要：</strong>{esc(act['summary'])}</p>
                  {f'<ul>{det_lis}</ul>' if det_lis else ''}
                </div>"""
            )

        actions_html = (
            "\n".join(action_cards)
            if action_cards
            else "<p class='muted'>本次会话暂未执行擦除任务。</p>"
        )

        html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>{esc(__app_name__)} 数据防恢复擦除审计证书</title>
<style>
  body {{ font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:32px; }}
  .cert {{ max-width:920px; margin:0 auto; background:#1e293b; border:1px solid #334155; border-radius:12px; padding:28px 32px; }}
  h1 {{ margin:0 0 6px; font-size:22px; color:#f8fafc; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-bottom:20px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px 20px; background:#0f172a; padding:14px 18px; border-radius:8px; font-size:13px; }}
  .seal {{ margin:16px 0 24px; padding:12px 16px; background:#0c2d48; border-left:4px solid #38bdf8; border-radius:6px; font-size:12px; word-break:break-all; }}
  h2 {{ font-size:16px; margin:22px 0 10px; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; background:#0f172a; border-radius:8px; overflow:hidden; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid #1e293b; text-align:left; }}
  th {{ background:#263349; color:#f8fafc; }}
  .action {{ background:#0f172a; border:1px solid #334155; border-radius:8px; padding:12px 16px; margin-bottom:10px; font-size:13px; }}
  .act-head {{ display:flex; justify-content:space-between; font-weight:700; margin-bottom:6px; }}
  .badge {{ padding:2px 8px; border-radius:4px; font-size:11px; }}
  .ok {{ background:#14532d; color:#86efac; }}
  .warn {{ background:#78350f; color:#fde68a; }}
  .muted {{ color:#94a3b8; }}
  ul {{ margin:6px 0 0 18px; color:#cbd5e1; }}
  @media print {{ body {{ background:#fff; color:#111; }} .cert {{ border:1px solid #ccc; background:#fff; }} table,.action,.grid {{ background:#f8fafc; color:#111; }} }}
</style>
</head>
<body>
<div class="cert">
  <h1>🛡 {esc(__app_name__)} 数据防恢复擦除审计证书</h1>
  <div class="sub">Sanitization & Anti-Recovery Verification Certificate</div>
  <div class="grid">
    <div><strong>生成时间：</strong>{esc(payload['created_at_local'])}</div>
    <div><strong>UTC 时间：</strong>{esc(payload['created_at_utc'])}</div>
    <div><strong>主机名：</strong>{esc(payload['hostname'])}</div>
    <div><strong>管理员权限：</strong>{'已提权' if payload['admin_privileges'] else '普通权限'}</div>
    <div style="grid-column:span 2;"><strong>操作系统：</strong>{esc(payload['os_info'])}</div>
  </div>
  <div class="seal">
    <strong>防篡改完整性校验指纹 (SHA-256)：</strong><br><code>{esc(digest)}</code>
  </div>
  <h2>物理磁盘与分区快照</h2>
  <table>
    <thead><tr><th>盘符</th><th>硬盘型号</th><th>序列号</th><th>介质/总线</th><th>文件系统</th><th>容量</th><th>BitLocker</th></tr></thead>
    <tbody>{drive_trs}</tbody>
  </table>
  <h2>本次安全擦除与系统加固记录</h2>
  {actions_html}
</div>
</body>
</html>"""
        p = Path(out_path)
        p.write_text(html_doc, encoding="utf-8")
        return p
