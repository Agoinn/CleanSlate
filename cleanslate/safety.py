"""安全护栏与权限检测模块。

防止误删 Windows 核心系统目录、提供管理员权限检测及提权重启能力。
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import Iterable

# 受保护的绝对系统目录前缀（统一小写规范化比较）
_PROTECTED_SYSTEM_PATHS: tuple[str, ...] = (
    "windows",
    "program files",
    "program files (x86)",
    "programdata\\microsoft",
    "recovery",
    "$winreagent",
    "system volume information",
    "boot",
    "efi",
)


def is_admin() -> bool:
    """检测当前进程是否具备 Windows 管理员权限。"""
    if os.name != "nt":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: Iterable[str] = ()) -> bool:
    """尝试通过 UAC 以管理员身份重新启动当前程序。

    Returns:
        True 表示成功拉起提权进程，False 表示失败或用户取消。
    """
    if os.name != "nt":
        return False
    executable = sys.executable
    if getattr(sys, "frozen", False):
        params = " ".join(f'"{arg}"' for arg in extra_args)
    else:
        script = str(Path(sys.argv[0]).resolve())
        all_args = [script, *extra_args]
        params = " ".join(f'"{arg}"' for arg in all_args)
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, params, None, 1
        )
        return ret > 32
    except Exception:
        return False


def normalize_win_path(path: str | os.PathLike[str]) -> str:
    """规范化路径用于安全对比（展开环境变量并统一斜杠与小写）。"""
    expanded = os.path.expandvars(str(path))
    resolved = os.path.abspath(expanded)
    return os.path.normcase(os.path.normpath(resolved))


def is_protected_path(path: str | os.PathLike[str]) -> bool:
    """判断路径是否属于禁止粉碎的操作系统关键路径或磁盘根目录。"""
    norm = normalize_win_path(path)
    p = Path(norm)

    # 1. 任何驱动器根目录（如 C:\, D:\）都不允许被直接粉碎
    if str(p) == p.anchor or len(p.parts) <= 1:
        return True

    # 2. 保护系统环境变量指向的核心目录及其父目录
    sys_drive = normalize_win_path(os.environ.get("SystemDrive", "C:") + os.sep)
    win_dir = normalize_win_path(os.environ.get("SystemRoot", "C:\\Windows"))

    if norm == win_dir or norm.startswith(win_dir + os.sep):
        return True

    # 3. 禁止粉碎任何盘符下的一级核心系统目录及其内部文件
    rel_parts = p.parts[1:]  # 去掉盘符部分
    if rel_parts:
        first_part = rel_parts[0].lower()
        two_parts = "\\".join(part.lower() for part in rel_parts[:2])
        if first_part in _PROTECTED_SYSTEM_PATHS or two_parts in _PROTECTED_SYSTEM_PATHS:
            return True

    # 4. 保护当前用户配置根目录本身（允许粉碎其下的特定子目录如 Temp/Cache，但不允许一键粉碎整个 C:\Users\<name>）
    user_profile = normalize_win_path(os.path.expanduser("~"))
    users_root = normalize_win_path(os.path.dirname(user_profile))
    if norm in (sys_drive.rstrip("\\"), users_root, user_profile):
        return True

    # 5. 保护 CleanSlate 自身所在目录
    app_root = normalize_win_path(Path(__file__).resolve().parent.parent)
    if norm == app_root:
        return True

    return False


def assert_safe_to_shred(path: str | os.PathLike[str]) -> Path:
    """校验路径是否允许执行粉碎操作，不安全则抛出 ValueError。"""
    if is_protected_path(path):
        raise ValueError(f"安全拦截：禁止粉碎系统关键路径或根目录 -> {path}")
    return Path(os.path.expandvars(str(path))).resolve()
