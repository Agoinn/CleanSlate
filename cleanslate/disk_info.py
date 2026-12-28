"""Windows 磁盘、分区、SSD/HDD 介质类型及 BitLocker 状态探测模块。"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional

_DRIVE_FIXED = 3
_DRIVE_REMOVABLE = 2


@dataclass(slots=True)
class DriveInfo:
    """单个逻辑分区的完整状态信息。"""

    letter: str
    mount_point: str
    label: str
    filesystem: str
    total_bytes: int
    free_bytes: int
    is_system: bool
    drive_type: str = "Fixed"  # Fixed / Removable
    media_type: str = "Unknown"  # SSD / HDD / Unknown
    bus_type: str = "Unknown"  # NVMe / SATA / USB / Unknown
    bitlocker_status: str = "Unknown"  # On / Off / Encrypting / Unknown
    disk_model: str = "Unknown"
    serial_number: str = "Unknown"

    @property
    def used_bytes(self) -> int:
        return max(0, self.total_bytes - self.free_bytes)

    @property
    def is_ssd(self) -> bool:
        return self.media_type.upper() == "SSD"

    @property
    def summary_tag(self) -> str:
        parts = [self.filesystem or "未知文件系统"]
        if self.media_type != "Unknown":
            parts.append(self.media_type)
        if self.bus_type not in ("Unknown", ""):
            parts.append(self.bus_type)
        if self.is_system:
            parts.append("系统盘")
        return " · ".join(parts)


def format_bytes(num_bytes: int) -> str:
    """将字节数格式化为人类可读的单位字符串。"""
    if num_bytes < 0:
        num_bytes = 0
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _get_volume_details_win32(mount_point: str) -> tuple[str, str]:
    """使用 Win32 API 获取卷标与文件系统类型。"""
    if os.name != "nt":
        return "", ""
    vol_name = ctypes.create_unicode_buffer(261)
    fs_name = ctypes.create_unicode_buffer(261)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(mount_point),
        vol_name,
        len(vol_name),
        None,
        None,
        None,
        fs_name,
        len(fs_name),
    )
    if not ok:
        return "", ""
    return vol_name.value, fs_name.value


def _query_physical_disk_map() -> dict[str, dict[str, str]]:
    """通过 PowerShell 一次性查询各盘符对应的物理介质类型（SSD/HDD）、总线与 BitLocker 状态。"""
    if os.name != "nt":
        return {}

    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$result = @{}
$parts = Get-Partition | Where-Object { $_.DriveLetter }
$disks = @{}
foreach ($d in (Get-PhysicalDisk)) {
    $disks[[string]$d.DeviceId] = $d
}
$blMap = @{}
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    foreach ($bl in (Get-BitLockerVolume)) {
        $letter = ($bl.MountPoint -replace ':', '').ToUpper()
        $blMap[$letter] = [string]$bl.ProtectionStatus
    }
}
foreach ($p in $parts) {
    $letter = ([string]$p.DriveLetter).ToUpper()
    $pd = $disks[[string]$p.DiskNumber]
    $media = if ($pd -and $pd.MediaType) { [string]$pd.MediaType } else { 'Unknown' }
    $bus = if ($pd -and $pd.BusType) { [string]$pd.BusType } else { 'Unknown' }
    if ($media -eq 'Unspecified' -and $bus -eq 'NVMe') { $media = 'SSD' }
    $model = if ($pd -and $pd.FriendlyName) { ([string]$pd.FriendlyName).Trim() } else { 'Unknown' }
    $serial = if ($pd -and $pd.SerialNumber) { ([string]$pd.SerialNumber).Trim() } else { 'Unknown' }
    $blStatus = if ($blMap.ContainsKey($letter)) { $blMap[$letter] } else { 'Unknown' }
    $result[$letter] = @{
        MediaType = $media
        BusType = $bus
        BitLocker = $blStatus
        Model = $model
        Serial = $serial
    }
}
$result | ConvertTo-Json -Compress
"""
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=creationflags,
        )
        raw = proc.stdout.strip()
        if not raw:
            return {}
        data = json.loads(raw)
        if isinstance(data, dict):
            return {k.upper(): v for k, v in data.items() if isinstance(v, dict)}
    except Exception:
        pass
    return {}


def list_drives(include_removable: bool = False) -> list[DriveInfo]:
    """列出当前 Windows 主机上可供安全擦除的磁盘分区。"""
    if os.name != "nt":
        return []

    sys_drive_letter = os.environ.get("SystemDrive", "C:").rstrip(":\\").upper()
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    phys_map = _query_physical_disk_map()
    drives: list[DriveInfo] = []

    for i in range(26):
        if not (bitmask & (1 << i)):
            continue
        letter = chr(ord("A") + i)
        mount_point = f"{letter}:\\"
        dtype = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(mount_point))
        if dtype == _DRIVE_FIXED:
            drive_type_str = "Fixed"
        elif dtype == _DRIVE_REMOVABLE and include_removable:
            drive_type_str = "Removable"
        else:
            continue

        try:
            usage = shutil.disk_usage(mount_point)
        except OSError:
            continue

        label, fs = _get_volume_details_win32(mount_point)
        meta = phys_map.get(letter, {})
        media_raw = meta.get("MediaType", "Unknown")
        if media_raw not in ("SSD", "HDD"):
            media_raw = "SSD" if meta.get("BusType") == "NVMe" else "Unknown"

        drives.append(
            DriveInfo(
                letter=letter,
                mount_point=mount_point,
                label=label or ("本地磁盘" if not letter == sys_drive_letter else "系统盘"),
                filesystem=fs or "Unknown",
                total_bytes=usage.total,
                free_bytes=usage.free,
                is_system=(letter == sys_drive_letter),
                drive_type=drive_type_str,
                media_type=media_raw,
                bus_type=meta.get("BusType", "Unknown"),
                bitlocker_status=meta.get("BitLocker", "Unknown"),
                disk_model=meta.get("Model", "Unknown") or "Unknown",
                serial_number=meta.get("Serial", "Unknown") or "Unknown",
            )
        )

    return drives


def get_system_status_snapshot() -> dict[str, Optional[str | int | bool]]:
    """获取当前系统关键防恢复隐患指标（卷影副本数量、休眠文件、页面文件清理策略）。"""
    snapshot: dict[str, Optional[str | int | bool]] = {
        "hiberfil_exists": os.path.exists(
            os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "hiberfil.sys")
        ),
        "hiberfil_size": 0,
        "shadow_copy_count": None,
        "clear_pagefile_at_shutdown": None,
    }
    hiber_path = os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "hiberfil.sys")
    try:
        if os.path.exists(hiber_path):
            snapshot["hiberfil_size"] = os.path.getsize(hiber_path)
    except OSError:
        pass

    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                ["vssadmin", "list", "shadows"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                out = proc.stdout
                if "No items found" in out or "找不到" in out:
                    snapshot["shadow_copy_count"] = 0
                else:
                    snapshot["shadow_copy_count"] = out.count("Shadow Copy ID:") + out.count(
                        "卷影副本 ID:"
                    )
        except Exception:
            pass

        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ClearPageFileAtShutdown")
                snapshot["clear_pagefile_at_shutdown"] = bool(int(val))
        except Exception:
            pass

    return snapshot
