"""Windows 11 风格现代化深色主题配置与高 DPI 适配。"""

from __future__ import annotations

import ctypes
import os
import tkinter as tk
from tkinter import ttk

COLORS = {
    "bg": "#0F172A",           # 深蓝灰主背景
    "surface": "#1E293B",      # 卡片背景
    "surface_alt": "#263349",  # 悬浮/次级卡片
    "border": "#334155",       # 分割线
    "text": "#F8FAFC",         # 主文本
    "text_muted": "#94A3B8",   # 辅助说明文本
    "accent": "#0EA5E9",       # 主强调色
    "accent_hover": "#38BDF8",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    "danger_hover": "#F87171",
    "badge_bg": "#0F2942",
}

FONT_FAMILY = "Microsoft YaHei UI" if os.name == "nt" else "Sans"


def enable_high_dpi() -> None:
    """开启 Windows 高 DPI 缩放感知，防止界面模糊。"""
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
    """配置全局 ttk 现代深色主题。"""
    root.configure(bg=COLORS["bg"])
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
    style.configure("Card.TFrame", background=COLORS["surface"], relief="flat")
    style.configure(
        "TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 10),
    )
    style.configure(
        "Card.TLabel",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 10),
    )
    style.configure(
        "Muted.TLabel",
        background=COLORS["surface"],
        foreground=COLORS["text_muted"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "Title.TLabel",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 15, "bold"),
    )
    style.configure(
        "CardTitle.TLabel",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 11, "bold"),
    )

    # Notebook 标签页样式
    style.configure(
        "TNotebook",
        background=COLORS["bg"],
        borderwidth=0,
        tabmargins=[0, 4, 0, 0],
    )
    style.configure(
        "TNotebook.Tab",
        background=COLORS["surface"],
        foreground=COLORS["text_muted"],
        padding=[16, 9],
        borderwidth=0,
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", COLORS["accent"]), ("active", COLORS["surface_alt"])],
        foreground=[("selected", "#FFFFFF"), ("active", COLORS["text"])],
    )

    # 按钮样式
    style.configure(
        "Accent.TButton",
        background=COLORS["accent"],
        foreground="#FFFFFF",
        borderwidth=0,
        padding=[16, 9],
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.map(
        "Accent.TButton",
        background=[("active", COLORS["accent_hover"]), ("disabled", "#334155")],
        foreground=[("disabled", "#64748B")],
    )

    style.configure(
        "Danger.TButton",
        background=COLORS["danger"],
        foreground="#FFFFFF",
        borderwidth=0,
        padding=[16, 9],
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.map(
        "Danger.TButton",
        background=[("active", COLORS["danger_hover"]), ("disabled", "#334155")],
        foreground=[("disabled", "#64748B")],
    )

    style.configure(
        "Secondary.TButton",
        background=COLORS["surface_alt"],
        foreground=COLORS["text"],
        borderwidth=1,
        padding=[12, 7],
        font=(FONT_FAMILY, 9),
    )
    style.map(
        "Secondary.TButton",
        background=[("active", "#334155")],
    )

    # Checkbutton & Radiobutton
    style.configure(
        "Card.TCheckbutton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 10),
    )
    style.map(
        "Card.TCheckbutton",
        background=[("active", COLORS["surface"])],
    )
    style.configure(
        "Card.TRadiobutton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        font=(FONT_FAMILY, 10),
    )
    style.map(
        "Card.TRadiobutton",
        background=[("active", COLORS["surface"])],
    )

    # Progressbar
    style.configure(
        "Accent.Horizontal.TProgressbar",
        troughcolor=COLORS["surface_alt"],
        background=COLORS["accent"],
        borderwidth=0,
        thickness=12,
    )

    return style
