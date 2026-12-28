"""基于纯标准库 Tkinter Canvas 绘制的现代极简 UI 组件库。

提供圆角按钮、iOS 风格开关、现代复选框、分段控制器、侧边导航项与平滑进度条，
彻底告别传统 ttk 组件的陈旧观感，同时保持零第三方运行依赖。
"""

from __future__ import annotations

import tkinter as tk
from typing import Callable

from .theme import COLORS, FONT_FAMILY


def draw_rounded_rect(
    canvas: tk.Canvas,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    radius: float,
    fill: str = "",
    outline: str = "",
    width: float = 1,
    tags: str | tuple[str, ...] = (),
) -> int:
    """使用平滑多边形在 Canvas 上绘制高锐度圆角矩形。"""
    r = max(0.0, min(radius, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    points = [
        x1 + r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1,
    ]
    return canvas.create_polygon(
        points,
        smooth=True,
        splinesteps=24,
        fill=fill,
        outline=outline,
        width=width,
        tags=tags,
    )


class PillButton(tk.Canvas):
    """现代圆角按钮，支持 primary / danger / secondary / ghost 四种语义样式。"""

    def __init__(
        self,
        master: tk.Misc,
        text: str,
        command: Callable[[], None] | None = None,
        variant: str = "primary",
        width: int | None = None,
        height: int = 38,
        radius: int = 10,
        font_size: int = 10,
        bold: bool = True,
        bg_parent: str | None = None,
    ) -> None:
        parent_bg = bg_parent or master.cget("bg")
        calc_width = width or max(96, len(text) * (font_size + 4) + 34)
        super().__init__(
            master,
            width=calc_width,
            height=height,
            bg=parent_bg,
            highlightthickness=0,
            borderwidth=0,
            cursor="hand2",
        )
        self._text = text
        self._command = command
        self._variant = variant
        self._btn_w = calc_width
        self._btn_h = height
        self._r = radius
        self._font = (FONT_FAMILY, font_size, "bold" if bold else "normal")
        self._state = "normal"
        self._hovered = False

        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self._redraw()

    def _palette(self) -> tuple[str, str, str]:
        if self._state == "disabled":
            return COLORS["disabled_bg"], COLORS["disabled_fg"], ""
        if self._variant == "primary":
            bg = COLORS["primary_hover"] if self._hovered else COLORS["primary"]
            return bg, "#FFFFFF", ""
        if self._variant == "danger":
            bg = COLORS["danger_hover"] if self._hovered else COLORS["danger"]
            return bg, "#FFFFFF", ""
        if self._variant == "ghost":
            bg = COLORS["card_hover"] if self._hovered else self.cget("bg")
            return bg, COLORS["text_secondary"], ""
        # secondary
        bg = COLORS["card_hover"] if self._hovered else COLORS["card"]
        return bg, COLORS["text"], COLORS["border_strong"]

    def _redraw(self) -> None:
        self.delete("all")
        fill, fg, outline = self._palette()
        draw_rounded_rect(
            self, 1, 1, self._btn_w - 1, self._btn_h - 1, self._r, fill=fill, outline=outline
        )
        self.create_text(
            self._btn_w / 2,
            self._btn_h / 2,
            text=self._text,
            fill=fg,
            font=self._font,
        )

    def configure_state(self, state: str) -> None:
        self._state = state
        self.configure(cursor="" if state == "disabled" else "hand2")
        self._redraw()

    def set_text(self, text: str) -> None:
        self._text = text
        self._redraw()

    def _on_enter(self, _e: tk.Event) -> None:
        if self._state != "disabled":
            self._hovered = True
            self._redraw()

    def _on_leave(self, _e: tk.Event) -> None:
        self._hovered = False
        self._redraw()

    def _on_press(self, _e: tk.Event) -> None:
        pass

    def _on_release(self, event: tk.Event) -> None:
        if self._state == "disabled":
            return
        if 0 <= event.x <= self._btn_w and 0 <= event.y <= self._btn_h and self._command:
            self._command()


class ToggleSwitch(tk.Canvas):
    """iOS / Win11 风格胶囊拨动开关。"""

    def __init__(
        self,
        master: tk.Misc,
        variable: tk.BooleanVar,
        bg_parent: str | None = None,
    ) -> None:
        parent_bg = bg_parent or master.cget("bg")
        super().__init__(
            master,
            width=40,
            height=22,
            bg=parent_bg,
            highlightthickness=0,
            borderwidth=0,
            cursor="hand2",
        )
        self._var = variable
        self.bind("<Button-1>", self._toggle)
        self._var.trace_add("write", lambda *_: self._redraw())
        self._redraw()

    def _toggle(self, _e: tk.Event) -> None:
        self._var.set(not self._var.get())

    def _redraw(self) -> None:
        self.delete("all")
        on = self._var.get()
        track = COLORS["primary"] if on else "#CBD5E1"
        draw_rounded_rect(self, 1, 1, 39, 21, 10, fill=track, outline="")
        cx = 29 if on else 11
        self.create_oval(cx - 7, 11 - 7, cx + 7, 11 + 7, fill="#FFFFFF", outline="")


class ModernCheck(tk.Canvas):
    """极简圆角复选框（带矢量勾选标记）。"""

    def __init__(
        self,
        master: tk.Misc,
        variable: tk.BooleanVar,
        bg_parent: str | None = None,
    ) -> None:
        parent_bg = bg_parent or master.cget("bg")
        super().__init__(
            master,
            width=20,
            height=20,
            bg=parent_bg,
            highlightthickness=0,
            borderwidth=0,
            cursor="hand2",
        )
        self._var = variable
        self.bind("<Button-1>", self._toggle)
        self._var.trace_add("write", lambda *_: self._redraw())
        self._redraw()

    def _toggle(self, _e: tk.Event) -> None:
        self._var.set(not self._var.get())

    def _redraw(self) -> None:
        self.delete("all")
        checked = self._var.get()
        if checked:
            draw_rounded_rect(
                self, 1, 1, 19, 19, 5, fill=COLORS["primary"], outline=COLORS["primary"]
            )
            self.create_line(5, 10, 8.5, 13.5, 15, 6.5, fill="#FFFFFF", width=2, capstyle="round", joinstyle="round")
        else:
            draw_rounded_rect(
                self, 1, 1, 19, 19, 5, fill="#FFFFFF", outline=COLORS["border_strong"], width=1.5
            )


class SegmentedControl(tk.Frame):
    """单行胶囊分段选择器（替代成排笨重的单选框）。"""

    def __init__(
        self,
        master: tk.Misc,
        options: list[tuple[str, str]],
        variable: tk.StringVar,
        on_change: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(master, bg="#E2E8F0", padx=3, pady=3)
        self._var = variable
        self._on_change = on_change
        self._buttons: dict[str, tk.Label] = {}

        for val, label in options:
            lbl = tk.Label(
                self,
                text=label,
                padx=12,
                pady=6,
                font=(FONT_FAMILY, 9, "bold"),
                cursor="hand2",
            )
            lbl.pack(side="left", padx=1)
            lbl.bind("<Button-1>", lambda _e, v=val: self._select(v))
            self._buttons[val] = lbl

        self._var.trace_add("write", lambda *_: self._refresh())
        self._refresh()

    def _select(self, val: str) -> None:
        self._var.set(val)
        if self._on_change:
            self._on_change(val)

    def _refresh(self) -> None:
        cur = self._var.get()
        for val, lbl in self._buttons.items():
            if val == cur:
                lbl.configure(bg="#FFFFFF", fg=COLORS["primary"])
            else:
                lbl.configure(bg="#E2E8F0", fg=COLORS["text_secondary"])


class ModernProgressBar(tk.Canvas):
    """8px 极简圆角进度条。"""

    def __init__(self, master: tk.Misc, height: int = 8, bg_parent: str | None = None) -> None:
        parent_bg = bg_parent or master.cget("bg")
        super().__init__(
            master, height=height, bg=parent_bg, highlightthickness=0, borderwidth=0
        )
        self._pct = 0.0
        self._h = height
        self.bind("<Configure>", lambda _e: self._redraw())

    def set(self, percent: float) -> None:
        self._pct = max(0.0, min(100.0, percent))
        self._redraw()

    def _redraw(self) -> None:
        self.delete("all")
        w = max(20, self.winfo_width())
        r = self._h / 2.0
        draw_rounded_rect(self, 0, 0, w, self._h, r, fill="#E2E8F0", outline="")
        if self._pct > 0:
            fill_w = max(self._h, w * (self._pct / 100.0))
            draw_rounded_rect(self, 0, 0, fill_w, self._h, r, fill=COLORS["primary"], outline="")


class DiskSpaceBar(tk.Canvas):
    """分区空间可视化条（已用空间 vs 待擦除空闲空间）。"""

    def __init__(self, master: tk.Misc, used_ratio: float, bg_parent: str | None = None) -> None:
        parent_bg = bg_parent or master.cget("bg")
        super().__init__(
            master, height=8, bg=parent_bg, highlightthickness=0, borderwidth=0
        )
        self._used_ratio = max(0.0, min(1.0, used_ratio))
        self.bind("<Configure>", lambda _e: self._redraw())

    def _redraw(self) -> None:
        self.delete("all")
        w = max(40, self.winfo_width())
        # 底层蓝色代表待安全覆写的空闲空间
        draw_rounded_rect(self, 0, 0, w, 8, 4, fill="#DBEAFE", outline="")
        # 左侧灰蓝代表受保护的现有系统/已用空间
        used_w = w * self._used_ratio
        if used_w >= 4:
            draw_rounded_rect(self, 0, 0, used_w, 8, 4, fill="#64748B", outline="")
