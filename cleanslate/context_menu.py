"""Windows 资源管理器右键菜单集成模块（HKCU 当前用户作用域，无需管理员权限）。"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_SHELL_KEY_NAME = "CleanSlateShred"
_MENU_LABEL = "使用 CleanSlate 彻底粉碎"


def _build_command_string() -> str:
    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        return f'"{exe}" --shred-gui "%1"'
    exe = sys.executable
    # 优先使用 pythonw.exe 避免弹出黑框控制台
    exe_path = Path(exe)
    if exe_path.name.lower() == "python.exe":
        pyw = exe_path.with_name("pythonw.exe")
        if pyw.exists():
            exe = str(pyw)
    main_script = str(Path(__file__).resolve().parent.parent / "main.py")
    return f'"{exe}" "{main_script}" --shred-gui "%1"'


def is_context_menu_installed() -> bool:
    """检测当前用户是否已集成资源管理器右键粉碎菜单。"""
    if os.name != "nt":
        return False
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            rf"Software\Classes\*\shell\{_SHELL_KEY_NAME}\command",
        ):
            return True
    except OSError:
        return False


def install_context_menu() -> tuple[bool, str]:
    """在 HKCU 注册文件与文件夹右键「使用 CleanSlate 彻底粉碎」菜单。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统"
    import winreg

    cmd = _build_command_string()
    icon = sys.executable
    targets = (
        rf"Software\Classes\*\shell\{_SHELL_KEY_NAME}",
        rf"Software\Classes\Directory\shell\{_SHELL_KEY_NAME}",
    )
    try:
        for reg_path in targets:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_path) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, _MENU_LABEL)
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{reg_path}\command") as ck:
                winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, cmd)
        return True, "已集成 Windows 右键菜单：「使用 CleanSlate 彻底粉碎」"
    except OSError as exc:
        return False, f"注册右键菜单失败: {exc}"


def uninstall_context_menu() -> tuple[bool, str]:
    """移除 HKCU 资源管理器右键粉碎菜单。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统"
    import winreg

    targets = (
        rf"Software\Classes\*\shell\{_SHELL_KEY_NAME}\command",
        rf"Software\Classes\*\shell\{_SHELL_KEY_NAME}",
        rf"Software\Classes\Directory\shell\{_SHELL_KEY_NAME}\command",
        rf"Software\Classes\Directory\shell\{_SHELL_KEY_NAME}",
    )
    for reg_path in targets:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, reg_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            return False, f"移除右键菜单失败: {exc}"
    return True, "已移除 Windows 资源管理器右键粉碎菜单"
