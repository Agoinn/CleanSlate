"""现代简约浅色主题配置（Nordic Studio 风格）与 Windows 高 DPI 适配。"""

from __future__ import annotations

import ctypes
import os
import tkinter as tk
from tkinter import ttk

COLORS = {
    "bg": "#F4F6F9",            # 柔和工作区底色
    "sidebar": "#FFFFFF",       # 侧边导航栏纯白
    "card": "#FFFFFF",          # 卡片纯白
    "card_subtle": "#F8FAFC",   # 卡片内部次级底色
    "card_hover": "#F1F5F9",    # 行悬停底色
    "border": "#E2E8F0",        # 1px 细分割线
    "border_strong": "#CBD5E1",
    "text": "#0F172A",          # 主文字（深墨色）
    "text_secondary": "#475569",
    "text_muted": "#94A3B8",    # 辅助说明
    "primary": "#2563EB",       # 品牌主色（钴蓝）
    "primary_hover": "#1D4ED8",
    "primary_soft": "#EFF6FF",
    "danger": "#DC2626",        # 危险/粉碎（克制深红）
    "danger_hover": "#B91C1C",
    "danger_soft": "#FEF2F2",
    "success": "#059669",       # 安全/校验通过（翡翠绿）
    "success_soft": "#ECFDF5",
    "warning": "#D97706",       # 提示/警告（琥珀）
    "warning_soft": "#FFFBEB",
    "disabled_bg": "#E2E8F0",
    "disabled_fg": "#94A3B8",
}

FONT_FAMILY = "Microsoft YaHei UI" if os.name == "nt" else "Sans"


def enable_high_dpi() -> None:
    """开启 Windows 高 DPI 缩放感知，确保字体与矢量组件锐利清晰。"""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def apply_theme(root: tk.Tk) -> ttk.Style:
    """配置极简滚动条与基础窗口样式。"""
    root.configure(bg=COLORS["bg"])

    # Windows 11 标题栏颜色微调（浅色沉浸 + 柔和边框）
    if os.name == "nt":
        try:
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
            # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 -> 0 (light mode)
            val = ctypes.c_int(0)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(val), ctypes.sizeof(val)
            )
        except Exception:
            pass

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(
        ".",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 10),
    )
    style.configure("TFrame", background=COLORS["bg"])

    # 极简无箭头细滚动条
    style.layout(
        "Clean.Vertical.TScrollbar",
        [
            (
                "Vertical.Scrollbar.trough",
                {
                    "sticky": "ns",
                    "children": [
                        ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})
                    ],
                },
            )
        ],
    )
    style.configure(
        "Clean.Vertical.TScrollbar",
        troughcolor=COLORS["bg"],
        background="#CBD5E1",
        borderwidth=0,
        relief="flat",
        width=8,
    )
    style.map(
        "Clean.Vertical.TScrollbar",
        background=[("active", "#94A3B8")],
    )
    return style
