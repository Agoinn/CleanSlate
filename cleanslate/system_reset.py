"""换机前体检、BitLocker 加密擦除建议及 Windows 系统重置联动模块。"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

from .disk_info import DriveInfo, format_bytes, get_system_status_snapshot, list_drives
from .safety import is_admin


@dataclass(slots=True)
class AuditItem:
    """换机防恢复安全体检单条目。"""

    title: str
    status: str  # OK / WARN / INFO
    detail: str


def run_presale_audit() -> list[AuditItem]:
    """执行整机防恢复状态体检，指出潜在数据泄露风险点。"""
    items: list[AuditItem] = []

    # 1. 管理员权限检查
    if is_admin():
        items.append(
            AuditItem(
                title="管理员权限状态",
                status="OK",
                detail="已获取管理员权限，可执行卷影副本删除、USN 日志清理、SSD TRIM 及页面文件清零。",
            )
        )
    else:
        items.append(
            AuditItem(
                title="管理员权限状态",
                status="WARN",
                detail="当前为普通用户权限。建议点击顶部「以管理员身份重启」以解锁卷影副本、USN 日志与休眠文件清理。",
            )
        )

    # 2. 磁盘介质与 BitLocker 状态检查
    drives: list[DriveInfo] = list_drives()
    ssd_off: list[str] = []
    ssd_unknown: list[str] = []
    for d in drives:
        if not d.is_ssd:
            continue
        if d.bitlocker_status in ("Off", "0"):
            ssd_off.append(f"{d.letter}:")
        elif d.bitlocker_status not in ("On", "1"):
            ssd_unknown.append(f"{d.letter}:")

    if ssd_off:
        items.append(
            AuditItem(
                title="SSD 闪存磨损均衡防护 (BitLocker)",
                status="WARN",
                detail=(
                    f"检测到 SSD 分区 {', '.join(ssd_off)} 未开启 BitLocker。"
                    "由于 SSD 存在冗余物理块与磨损均衡，强烈建议在执行「空闲空间覆写 + TRIM」的同时，"
                    "在重置 Windows 时务必勾选「清理数据」，或先开启设备加密再销毁密钥。"
                ),
            )
        )
    elif ssd_unknown:
        items.append(
            AuditItem(
                title="SSD 闪存磨损均衡防护 (BitLocker)",
                status="WARN",
                detail=(
                    f"检测到 SSD 分区 {', '.join(ssd_unknown)}（需管理员权限读取 BitLocker 加密状态）。"
                    "换机交付时请务必执行「空闲空间覆写 + SSD TRIM」，并在 Windows 重置时开启「清理数据」。"
                ),
            )
        )
    elif any(d.is_ssd for d in drives):
        items.append(
            AuditItem(
                title="SSD 加密防护状态",
                status="OK",
                detail="SSD 分区已启用 BitLocker 保护。重置或清除 TPM 密钥后，底层闪存块在密码学上不可恢复。",
            )
        )

    # 3. 卷影副本 / 休眠文件 / 页面文件检查
    snap = get_system_status_snapshot()
    vss_cnt = snap.get("shadow_copy_count")
    if isinstance(vss_cnt, int) and vss_cnt > 0:
        items.append(
            AuditItem(
                title="Windows 卷影副本 (VSS)",
                status="WARN",
                detail=f"发现 {vss_cnt} 个历史卷影副本！恢复软件可直接从中提取已被删除的文件，务必执行清理。",
            )
        )
    elif vss_cnt == 0:
        items.append(
            AuditItem(
                title="Windows 卷影副本 (VSS)",
                status="OK",
                detail="当前未发现历史卷影副本残留。",
            )
        )

    if snap.get("hiberfil_exists"):
        hsize = int(snap.get("hiberfil_size") or 0)
        items.append(
            AuditItem(
                title="休眠内存快照 (hiberfil.sys)",
                status="WARN",
                detail=f"存在约 {format_bytes(hsize)} 的休眠文件，其中保存了历史内存数据与密码快照，建议关闭休眠清除。",
            )
        )
    else:
        items.append(
            AuditItem(
                title="休眠内存快照 (hiberfil.sys)",
                status="OK",
                detail="未检测到 hiberfil.sys 文件。",
            )
        )

    if snap.get("clear_pagefile_at_shutdown"):
        items.append(
            AuditItem(
                title="虚拟内存页面文件清零策略",
                status="OK",
                detail="已启用关机自动清零 pagefile.sys。",
            )
        )
    else:
        items.append(
            AuditItem(
                title="虚拟内存页面文件清零策略",
                status="WARN",
                detail="尚未启用关机清零 pagefile.sys，重启/交机前建议开启此策略，防止内存交换文件泄露信息。",
            )
        )

    return items


def open_windows_recovery_settings() -> tuple[bool, str]:
    """打开 Windows‘恢复 / 重置此电脑’系统设置页面。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统"
    try:
        os.startfile("ms-settings:recovery")  # type: ignore[attr-defined]
        return True, "已打开 Windows 系统「恢复」设置页面"
    except Exception:
        try:
            subprocess.Popen(["systemreset"], shell=False)
            return True, "已启动 Windows 系统重置向导"
        except Exception as exc:
            return False, f"无法打开系统重置界面: {exc}"


def get_reset_and_post_wipe_guide() -> str:
    """返回标准防恢复换机操作SOP指南文本。"""
    return """【换机防恢复标准流程（两步彻底封堵数据还原）】

■ 场景 A：您正准备换电脑，还没有重置系统（推荐流程）
  1. 备份重要个人文件到新电脑或移动硬盘，并在浏览器、微信、云盘退出账号。
  2. 在本软件「1. 一站式换机清理」中：
     - 勾选并安全粉碎浏览器密码库、SSH/Git 凭据、隐私痕迹及已备份的个人目录；
     - 执行「系统防恢复清理」（清空回收站、删除卷影副本、清除 USN 日志、关闭休眠、开启关机清零页面文件）。
  3. 点击「打开 Windows 重置此电脑」：
     - 选择「删除所有内容」→「本地重新安装」；
     - 关键步骤：点击「更改设置」，务必将「清理数据 (Clean data)」设为「是」！
       （注：默认“否”仅做快速格式化，极易被 DiskGenius / Recuva 恢复！）
  4. 重置完成后进入全新桌面（建议建一个临时离线本地账户跳过联网），再次运行本软件「2. 重置后防恢复深擦」，
     对所有分区（C:/D:/E: 等）执行一次空闲空间覆写 + MFT 刷写 + SSD TRIM。完成后删除本软件即可放心交付！

■ 场景 B：您已经重置完电脑（或手动删完了文件），现在担心被技术恢复
  1. 直接切换到「2. 重置后防恢复深擦」标签页；
  2. 勾选所有需要防护的磁盘分区（特别是曾存放照片、文档、微信的 D:/E: 盘，以及 C: 盘）；
  3. 勾选「刷写 NTFS MFT 残留」与「清理卷影副本/USN 日志」，SSD 盘保持开启自动 TRIM；
  4. 点击「开始深度防恢复擦除」，程序不会动任何现有系统文件，只把所有“已删除但仍残留数据的空闲扇区”全部覆盖抹净。

■ 终极加固提示（针对固态硬盘 SSD / NVMe）：
  - 如果旧电脑支持 BitLocker，开启整盘加密后，在重置系统并清除 BIOS 中的 TPM 密钥后，
    即便有人用物理拆芯片法读取闪存颗粒，得到的也只是无法解密的随机密文。
"""
