"""CleanSlate 桌面图形主界面。

包含四个核心功能区：
1. 一站式换机清理（隐私痕迹扫描粉碎 + 系统级防恢复加固）
2. 重置后防恢复深擦（仅覆写空闲空间/MFT 残留/SSD TRIM，不删现有系统文件）
3. 文件/文件夹强力粉碎机（自定义拖拽/选择路径彻底抹除）
4. 系统重置与换机体检（BitLocker/卷影副本/休眠/页面文件审计与 Windows 重置指引）
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable

from .. import __app_name__, __version__
from ..disk_info import DriveInfo, format_bytes, list_drives
from ..privacy_scanner import (
    PrivacyItem,
    detect_running_browsers,
    scan_privacy_items,
)
from ..safety import is_admin, is_protected_path, relaunch_as_admin
from ..system_reset import (
    get_reset_and_post_wipe_guide,
    open_windows_recovery_settings,
    run_presale_audit,
)
from ..wipe_engine import (
    WIPE_METHOD_LABELS,
    WipeCancelledError,
    WipeMethod,
    WipeProgress,
    delete_shadow_copies,
    disable_hibernation,
    empty_recycle_bin,
    enable_clear_pagefile_at_shutdown,
    flush_dns_and_clipboard,
    purge_usn_journal,
    shred_paths,
    wipe_free_space,
)
from .theme import COLORS, FONT_FAMILY, apply_theme, enable_high_dpi


class ScrollableFrame(ttk.Frame):
    """支持鼠标滚轮与自适应宽度的垂直滚动容器。"""

    def __init__(self, master: tk.Misc, bg: str = COLORS["bg"]) -> None:
        super().__init__(master)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, borderwidth=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self._window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

    def _on_inner_configure(self, _event: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def _on_mousewheel(self, event: tk.Event) -> None:
        delta = int(-1 * (event.delta / 120)) if event.delta else 0
        if delta:
            self.canvas.yview_scroll(delta, "units")

    def _bind_wheel(self, _event: tk.Event) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

    def _unbind_wheel(self, _event: tk.Event) -> None:
        self.canvas.unbind_all("<MouseWheel>")


class CleanSlateApp:
    """CleanSlate 主窗口控制器。"""

    def __init__(self) -> None:
        enable_high_dpi()
        self.root = tk.Tk()
        self.root.title(f"{__app_name__} v{__version__} - 换机防数据恢复安全擦除工具")
        self.root.geometry("1040x760")
        self.root.minsize(920, 660)
        apply_theme(self.root)

        self._ui_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._cancel_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._is_busy = False

        # 状态数据
        self._privacy_items: list[PrivacyItem] = []
        self._privacy_vars: dict[str, tk.BooleanVar] = {}
        self._drives: list[DriveInfo] = []
        self._drive_vars: dict[str, tk.BooleanVar] = {}
        self._shred_targets: list[Path] = []

        self._build_layout()
        self._refresh_privacy_scan()
        self._refresh_drives()
        self._refresh_audit()
        self.root.after(80, self._poll_ui_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # 布局构建
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        # 顶部标题与权限栏
        header = tk.Frame(self.root, bg=COLORS["bg"], padx=20, pady=14)
        header.pack(fill="x")

        title_box = tk.Frame(header, bg=COLORS["bg"])
        title_box.pack(side="left", fill="x", expand=True)
        tk.Label(
            title_box,
            text=f"🛡 {__app_name__}",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 16, "bold"),
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="专为换机/转卖旧电脑打造：彻底清除隐私痕迹、卷影副本与空闲扇区残留，防止技术恢复",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(2, 0))

        right_box = tk.Frame(header, bg=COLORS["bg"])
        right_box.pack(side="right")

        admin_ok = is_admin()
        badge_bg = "#14532D" if admin_ok else "#78350F"
        badge_fg = "#86EFAC" if admin_ok else "#FDE68A"
        badge_text = "✓ 已获取管理员权限" if admin_ok else "⚠ 普通用户权限（部分底层清理受限）"
        tk.Label(
            right_box,
            text=badge_text,
            bg=badge_bg,
            fg=badge_fg,
            padx=10,
            pady=5,
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(side="left", padx=(0, 8))

        if not admin_ok:
            ttk.Button(
                right_box,
                text="以管理员身份重启",
                style="Secondary.TButton",
                command=self._elevate_self,
            ).pack(side="left")

        # 主体标签页
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        self.tab_one_stop = ttk.Frame(self.notebook)
        self.tab_post_reset = ttk.Frame(self.notebook)
        self.tab_shredder = ttk.Frame(self.notebook)
        self.tab_reset_guide = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_one_stop, text=" 1. 一站式换机清理 ")
        self.notebook.add(self.tab_post_reset, text=" 2. 重置后防恢复深擦 ")
        self.notebook.add(self.tab_shredder, text=" 3. 文件强力粉碎机 ")
        self.notebook.add(self.tab_reset_guide, text=" 4. 换机体检与系统重置 ")

        self._build_tab_one_stop()
        self._build_tab_post_reset()
        self._build_tab_shredder()
        self._build_tab_reset_guide()

        # 底部全局进度条与操作日志面板
        footer = tk.Frame(
            self.root,
            bg=COLORS["surface"],
            padx=16,
            pady=10,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        footer.pack(fill="x", padx=16, pady=(0, 14))

        prog_top = tk.Frame(footer, bg=COLORS["surface"])
        prog_top.pack(fill="x")

        self.lbl_phase = tk.Label(
            prog_top,
            text="就绪：请选择上方模式并核对清理项目",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        )
        self.lbl_phase.pack(side="left")

        self.lbl_metrics = tk.Label(
            prog_top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["accent_hover"],
            font=(FONT_FAMILY, 9),
        )
        self.lbl_metrics.pack(side="right")

        prog_mid = tk.Frame(footer, bg=COLORS["surface"])
        prog_mid.pack(fill="x", pady=(6, 6))

        self.progress_var = tk.DoubleVar(value=0.0)
        self.progressbar = ttk.Progressbar(
            prog_mid,
            variable=self.progress_var,
            maximum=100.0,
            style="Accent.Horizontal.TProgressbar",
        )
        self.progressbar.pack(side="left", fill="x", expand=True, padx=(0, 10))

        self.btn_cancel = ttk.Button(
            prog_mid,
            text="取消当前任务",
            style="Danger.TButton",
            command=self._cancel_current_task,
            state="disabled",
        )
        self.btn_cancel.pack(side="right")

        self.log_text = tk.Text(
            footer,
            height=4,
            bg="#0B1220",
            fg="#CBD5E1",
            insertbackground=COLORS["text"],
            relief="flat",
            font=("Consolas", 9),
            state="disabled",
        )
        self.log_text.pack(fill="x")

    # ------------------------------------------------------------------
    # Tab 1: 一站式换机清理
    # ------------------------------------------------------------------
    def _build_tab_one_stop(self) -> None:
        container = tk.Frame(self.tab_one_stop, bg=COLORS["bg"], padx=8, pady=8)
        container.pack(fill="both", expand=True)

        # 左侧：隐私扫描列表
        left = tk.Frame(container, bg=COLORS["surface"], padx=12, pady=12)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        l_head = tk.Frame(left, bg=COLORS["surface"])
        l_head.pack(fill="x", pady=(0, 8))
        tk.Label(
            l_head,
            text="隐私与敏感残留扫描（安全粉碎后不可恢复）",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(side="left")
        ttk.Button(
            l_head,
            text="重新扫描",
            style="Secondary.TButton",
            command=self._refresh_privacy_scan,
        ).pack(side="right")

        self.privacy_scroll = ScrollableFrame(left, bg=COLORS["surface"])
        self.privacy_scroll.pack(fill="both", expand=True)

        # 右侧：系统级防恢复开关 + 执行按钮
        right = tk.Frame(container, bg=COLORS["surface"], padx=14, pady=12, width=330)
        right.pack(side="right", fill="y")
        right.pack_propagate(False)

        tk.Label(
            right,
            text="系统级防恢复加固项",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        self.var_sys_recycle = tk.BooleanVar(value=True)
        self.var_sys_vss = tk.BooleanVar(value=True)
        self.var_sys_usn = tk.BooleanVar(value=True)
        self.var_sys_hiber = tk.BooleanVar(value=True)
        self.var_sys_pagefile = tk.BooleanVar(value=True)
        self.var_sys_clip_dns = tk.BooleanVar(value=True)

        sys_checks = [
            (self.var_sys_recycle, "清空全部盘符回收站"),
            (self.var_sys_vss, "删除 Windows 卷影副本 (VSS)"),
            (self.var_sys_usn, "清除 NTFS USN 文件变更日志"),
            (self.var_sys_hiber, "关闭休眠并删除 hiberfil.sys"),
            (self.var_sys_pagefile, "关机自动清零虚拟内存 pagefile.sys"),
            (self.var_sys_clip_dns, "清空剪贴板与 DNS 解析缓存"),
        ]
        for var, text in sys_checks:
            ttk.Checkbutton(right, text=text, variable=var, style="Card.TCheckbutton").pack(
                anchor="w", pady=3
            )

        ttk.Separator(right, orient="horizontal").pack(fill="x", pady=12)

        tk.Label(
            right,
            text="粉碎覆写算法",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(anchor="w", pady=(0, 4))

        self.one_stop_method_var = tk.StringVar(value=WipeMethod.RANDOM.value)
        for m in (WipeMethod.RANDOM, WipeMethod.ZERO, WipeMethod.DOD_3PASS):
            ttk.Radiobutton(
                right,
                text=WIPE_METHOD_LABELS[m].split("（")[0],
                value=m.value,
                variable=self.one_stop_method_var,
                style="Card.TRadiobutton",
            ).pack(anchor="w", pady=2)

        ttk.Separator(right, orient="horizontal").pack(fill="x", pady=12)

        self.lbl_one_stop_summary = tk.Label(
            right,
            text="当前已选：计算中...",
            bg=COLORS["surface"],
            fg=COLORS["accent_hover"],
            justify="left",
            wraplength=300,
            font=(FONT_FAMILY, 9),
        )
        self.lbl_one_stop_summary.pack(anchor="w", pady=(0, 10))

        self.btn_run_one_stop = ttk.Button(
            right,
            text="执行一键隐私粉碎与系统加固",
            style="Danger.TButton",
            command=self._start_one_stop_cleanup,
        )
        self.btn_run_one_stop.pack(fill="x", pady=(0, 8))

        ttk.Button(
            right,
            text="下一步：打开系统重置或深擦空闲区 →",
            style="Secondary.TButton",
            command=lambda: self.notebook.select(self.tab_post_reset),
        ).pack(fill="x")

    # ------------------------------------------------------------------
    # Tab 2: 重置后防恢复深擦
    # ------------------------------------------------------------------
    def _build_tab_post_reset(self) -> None:
        container = tk.Frame(self.tab_post_reset, bg=COLORS["bg"], padx=10, pady=10)
        container.pack(fill="both", expand=True)

        # 说明横幅
        banner = tk.Frame(
            container,
            bg="#0C2D48",
            padx=14,
            pady=10,
            highlightbackground=COLORS["accent"],
            highlightthickness=1,
        )
        banner.pack(fill="x", pady=(0, 10))
        tk.Label(
            banner,
            text="适用场景：您已完成「Windows 重置此电脑」或已手动删除旧文件，担心被 DiskGenius / Recuva 等工具恢复数据。",
            bg="#0C2D48",
            fg="#E0F2FE",
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(anchor="w")
        tk.Label(
            banner,
            text="安全承诺：本模式绝对不会删除任何现存文件与系统程序，仅向“已删除数据所在的空闲扇区 / MFT 槽位”覆写数据并触发 SSD TRIM。",
            bg="#0C2D48",
            fg="#BAE6FD",
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(2, 0))

        body = tk.Frame(container, bg=COLORS["bg"])
        body.pack(fill="both", expand=True)

        # 左侧磁盘列表
        left = tk.Frame(body, bg=COLORS["surface"], padx=12, pady=12)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        d_head = tk.Frame(left, bg=COLORS["surface"])
        d_head.pack(fill="x", pady=(0, 8))
        tk.Label(
            d_head,
            text="选择需要深擦空闲空间的磁盘分区",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(side="left")
        ttk.Button(
            d_head,
            text="刷新磁盘列表",
            style="Secondary.TButton",
            command=self._refresh_drives,
        ).pack(side="right")

        self.drive_scroll = ScrollableFrame(left, bg=COLORS["surface"])
        self.drive_scroll.pack(fill="both", expand=True)

        # 右侧配置面板
        right = tk.Frame(body, bg=COLORS["surface"], padx=14, pady=12, width=350)
        right.pack(side="right", fill="y")
        right.pack_propagate(False)

        tk.Label(
            right,
            text="空闲空间覆写算法",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        self.free_method_var = tk.StringVar(value=WipeMethod.ZERO.value)
        for m in (WipeMethod.ZERO, WipeMethod.RANDOM, WipeMethod.DOD_3PASS):
            ttk.Radiobutton(
                right,
                text=WIPE_METHOD_LABELS[m],
                value=m.value,
                variable=self.free_method_var,
                style="Card.TRadiobutton",
            ).pack(anchor="w", pady=4)

        ttk.Separator(right, orient="horizontal").pack(fill="x", pady=12)

        tk.Label(
            right,
            text="防恢复增强选项",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        self.var_scrub_mft = tk.BooleanVar(value=True)
        self.var_auto_trim = tk.BooleanVar(value=True)
        self.var_wipe_vss_usn = tk.BooleanVar(value=True)

        ttk.Checkbutton(
            right,
            text="刷写 NTFS MFT 历史文件名与小文件槽位",
            variable=self.var_scrub_mft,
            style="Card.TCheckbutton",
        ).pack(anchor="w", pady=3)
        ttk.Checkbutton(
            right,
            text="SSD 分区覆写后自动执行 TRIM 物理擦除",
            variable=self.var_auto_trim,
            style="Card.TCheckbutton",
        ).pack(anchor="w", pady=3)
        ttk.Checkbutton(
            right,
            text="同步清除卷影副本 (VSS) 与 USN 日志",
            variable=self.var_wipe_vss_usn,
            style="Card.TCheckbutton",
        ).pack(anchor="w", pady=3)

        tk.Label(
            right,
            text="\n提示：系统盘会自动保留 64 MB 安全缓冲空间，写入完成后自动删除全部临时占位文件，磁盘可用空间将完整归还。",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            wraplength=320,
            justify="left",
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(6, 12))

        self.btn_run_free_wipe = ttk.Button(
            right,
            text="开始深度防恢复擦除",
            style="Accent.TButton",
            command=self._start_free_space_wipe,
        )
        self.btn_run_free_wipe.pack(fill="x")

    # ------------------------------------------------------------------
    # Tab 3: 文件强力粉碎机
    # ------------------------------------------------------------------
    def _build_tab_shredder(self) -> None:
        container = tk.Frame(self.tab_shredder, bg=COLORS["surface"], padx=16, pady=14)
        container.pack(fill="both", expand=True, padx=10, pady=10)

        tk.Label(
            container,
            text="文件与文件夹强力粉碎机（覆写内容 + 混淆重命名 MFT 记录 + 永久删除）",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w")
        tk.Label(
            container,
            text="粉碎后的文件无法通过回收站或任何专业数据恢复软件找回。系统核心目录受内置安全护栏保护，不可被误选。",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(2, 10))

        toolbar = tk.Frame(container, bg=COLORS["surface"])
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(
            toolbar, text="+ 添加文件", style="Secondary.TButton", command=self._add_shred_files
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            toolbar, text="+ 添加文件夹", style="Secondary.TButton", command=self._add_shred_folder
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            toolbar, text="移除选中", style="Secondary.TButton", command=self._remove_shred_selected
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            toolbar, text="清空列表", style="Secondary.TButton", command=self._clear_shred_list
        ).pack(side="left")

        self.shred_listbox = tk.Listbox(
            container,
            bg="#0B1220",
            fg=COLORS["text"],
            selectbackground=COLORS["accent"],
            relief="flat",
            font=("Consolas", 10),
            selectmode=tk.EXTENDED,
        )
        self.shred_listbox.pack(fill="both", expand=True, pady=(0, 10))

        bottom = tk.Frame(container, bg=COLORS["surface"])
        bottom.pack(fill="x")

        tk.Label(
            bottom,
            text="粉碎算法：",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(side="left")

        self.shred_method_var = tk.StringVar(value=WipeMethod.RANDOM.value)
        for m in (WipeMethod.RANDOM, WipeMethod.ZERO, WipeMethod.DOD_3PASS):
            ttk.Radiobutton(
                bottom,
                text=WIPE_METHOD_LABELS[m].split("（")[0],
                value=m.value,
                variable=self.shred_method_var,
                style="Card.TRadiobutton",
            ).pack(side="left", padx=8)

        self.btn_run_shred = ttk.Button(
            bottom,
            text="立即彻底粉碎以上项目",
            style="Danger.TButton",
            command=self._start_custom_shred,
        )
        self.btn_run_shred.pack(side="right")

    # ------------------------------------------------------------------
    # Tab 4: 换机体检与系统重置
    # ------------------------------------------------------------------
    def _build_tab_reset_guide(self) -> None:
        container = tk.Frame(self.tab_reset_guide, bg=COLORS["bg"], padx=10, pady=10)
        container.pack(fill="both", expand=True)

        # 上半部分：体检卡片 + 操作按钮
        top = tk.Frame(container, bg=COLORS["surface"], padx=14, pady=12)
        top.pack(fill="x", pady=(0, 10))

        t_head = tk.Frame(top, bg=COLORS["surface"])
        t_head.pack(fill="x", pady=(0, 8))
        tk.Label(
            t_head,
            text="整机防恢复状态体检",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(side="left")
        ttk.Button(
            t_head,
            text="重新体检",
            style="Secondary.TButton",
            command=self._refresh_audit,
        ).pack(side="right")

        self.audit_container = tk.Frame(top, bg=COLORS["surface"])
        self.audit_container.pack(fill="x", pady=(0, 10))

        actions = tk.Frame(top, bg=COLORS["surface"])
        actions.pack(fill="x")
        ttk.Button(
            actions,
            text="打开 Windows「重置此电脑」系统设置",
            style="Accent.TButton",
            command=self._open_win_reset,
        ).pack(side="left", padx=(0, 10))
        self.btn_sys_harden = ttk.Button(
            actions,
            text="一键执行系统级防恢复加固（VSS + 休眠 + 页面文件 + USN）",
            style="Secondary.TButton",
            command=self._start_system_hardening_only,
        )
        self.btn_sys_harden.pack(side="left")

        # 下半部分：标准 SOP 指南
        bottom = tk.Frame(container, bg=COLORS["surface"], padx=14, pady=12)
        bottom.pack(fill="both", expand=True)

        tk.Label(
            bottom,
            text="换机防恢复标准操作指引 (SOP)",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        guide_box = tk.Text(
            bottom,
            bg="#0B1220",
            fg="#E2E8F0",
            relief="flat",
            font=(FONT_FAMILY, 10),
            wrap="word",
            padx=12,
            pady=10,
        )
        guide_box.insert("1.0", get_reset_and_post_wipe_guide())
        guide_box.configure(state="disabled")
        guide_box.pack(fill="both", expand=True)

    # ------------------------------------------------------------------
    # 数据刷新逻辑
    # ------------------------------------------------------------------
    def _refresh_privacy_scan(self) -> None:
        for child in self.privacy_scroll.inner.winfo_children():
            child.destroy()
        self._privacy_items = scan_privacy_items()
        self._privacy_vars.clear()

        if not self._privacy_items:
            tk.Label(
                self.privacy_scroll.inner,
                text="未检测到常见隐私痕迹或残留目录。",
                bg=COLORS["surface"],
                fg=COLORS["text_muted"],
                pady=20,
            ).pack()
            self._update_privacy_summary()
            return

        current_cat = None
        for item in self._privacy_items:
            if item.category != current_cat:
                current_cat = item.category
                tk.Label(
                    self.privacy_scroll.inner,
                    text=f"▎ {current_cat}",
                    bg=COLORS["surface"],
                    fg=COLORS["accent_hover"],
                    font=(FONT_FAMILY, 10, "bold"),
                    pady=6,
                ).pack(anchor="w", padx=4)

            row = tk.Frame(
                self.privacy_scroll.inner,
                bg=COLORS["surface_alt"],
                padx=10,
                pady=8,
            )
            row.pack(fill="x", padx=4, pady=3)

            var = tk.BooleanVar(value=item.default_selected)
            var.trace_add("write", lambda *_: self._update_privacy_summary())
            self._privacy_vars[item.item_id] = var

            top_line = tk.Frame(row, bg=COLORS["surface_alt"])
            top_line.pack(fill="x")

            cb = tk.Checkbutton(
                top_line,
                text=item.name,
                variable=var,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                selectcolor="#0F172A",
                activebackground=COLORS["surface_alt"],
                activeforeground=COLORS["text"],
                font=(FONT_FAMILY, 10, "bold"),
            )
            cb.pack(side="left")

            risk_color = (
                COLORS["danger"]
                if item.risk_level == "高"
                else (COLORS["warning"] if item.risk_level == "中" else COLORS["success"])
            )
            tk.Label(
                top_line,
                text=f"风险:{item.risk_level} | {item.file_count} 文件 | {format_bytes(item.size_bytes)}",
                bg=COLORS["surface_alt"],
                fg=risk_color,
                font=(FONT_FAMILY, 9, "bold"),
            ).pack(side="right")

            tk.Label(
                row,
                text=item.description,
                bg=COLORS["surface_alt"],
                fg=COLORS["text_muted"],
                wraplength=560,
                justify="left",
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w", padx=(22, 0), pady=(2, 0))

        self._update_privacy_summary()

    def _update_privacy_summary(self) -> None:
        selected = [
            it for it in self._privacy_items if self._privacy_vars.get(it.item_id) and self._privacy_vars[it.item_id].get()
        ]
        total_files = sum(it.file_count for it in selected)
        total_bytes = sum(it.size_bytes for it in selected)
        self.lbl_one_stop_summary.configure(
            text=f"已勾选 {len(selected)} 项隐私数据\n预计粉碎：{total_files} 个文件（{format_bytes(total_bytes)}）"
        )

    def _refresh_drives(self) -> None:
        for child in self.drive_scroll.inner.winfo_children():
            child.destroy()
        self._drives = list_drives(include_removable=True)
        self._drive_vars.clear()

        for d in self._drives:
            card = tk.Frame(
                self.drive_scroll.inner,
                bg=COLORS["surface_alt"],
                padx=12,
                pady=10,
            )
            card.pack(fill="x", padx=4, pady=4)

            # 默认勾选除移动磁盘外的分区或非只读分区
            default_chk = d.drive_type == "Fixed"
            var = tk.BooleanVar(value=default_chk)
            self._drive_vars[d.letter] = var

            top = tk.Frame(card, bg=COLORS["surface_alt"])
            top.pack(fill="x")

            tk.Checkbutton(
                top,
                text=f"{d.letter}: 盘  ({d.label})",
                variable=var,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                selectcolor="#0F172A",
                activebackground=COLORS["surface_alt"],
                activeforeground=COLORS["text"],
                font=(FONT_FAMILY, 11, "bold"),
            ).pack(side="left")

            tk.Label(
                top,
                text=d.summary_tag,
                bg=COLORS["badge_bg"],
                fg=COLORS["accent_hover"],
                padx=8,
                pady=2,
                font=(FONT_FAMILY, 9),
            ).pack(side="right")

            bl_text = (
                "已启用 BitLocker"
                if d.bitlocker_status in ("On", "1")
                else ("未加密" if d.bitlocker_status in ("Off", "0") else f"BitLocker: {d.bitlocker_status}")
            )
            info_line = (
                f"可用空间（待覆写区域）: {format_bytes(d.free_bytes)} / "
                f"总容量: {format_bytes(d.total_bytes)}  |  {bl_text}"
            )
            tk.Label(
                card,
                text=info_line,
                bg=COLORS["surface_alt"],
                fg=COLORS["text_muted"],
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w", padx=(24, 0), pady=(4, 0))

    def _refresh_audit(self) -> None:
        for child in self.audit_container.winfo_children():
            child.destroy()
        for item in run_presale_audit():
            row = tk.Frame(self.audit_container, bg=COLORS["surface_alt"], padx=10, pady=7)
            row.pack(fill="x", pady=3)
            icon = "✓" if item.status == "OK" else "⚠"
            color = COLORS["success"] if item.status == "OK" else COLORS["warning"]
            tk.Label(
                row,
                text=f"{icon} {item.title}",
                bg=COLORS["surface_alt"],
                fg=color,
                font=(FONT_FAMILY, 10, "bold"),
            ).pack(anchor="w")
            tk.Label(
                row,
                text=item.detail,
                bg=COLORS["surface_alt"],
                fg=COLORS["text_muted"],
                wraplength=920,
                justify="left",
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w", padx=(18, 0))

    # ------------------------------------------------------------------
    # 文件粉碎机列表操作
    # ------------------------------------------------------------------
    def _add_shred_files(self) -> None:
        files = filedialog.askopenfilenames(title="选择要永久粉碎的文件")
        for f in files:
            p = Path(f)
            if is_protected_path(p):
                messagebox.showwarning("安全拦截", f"系统保护路径禁止加入粉碎列表：\n{p}")
                continue
            if p not in self._shred_targets:
                self._shred_targets.append(p)
                self.shred_listbox.insert("end", str(p))

    def _add_shred_folder(self) -> None:
        folder = filedialog.askdirectory(title="选择要永久粉碎的文件夹")
        if not folder:
            return
        p = Path(folder)
        if is_protected_path(p):
            messagebox.showwarning("安全拦截", f"系统核心目录或盘符根目录禁止粉碎：\n{p}")
            return
        if p not in self._shred_targets:
            self._shred_targets.append(p)
            self.shred_listbox.insert("end", f"[目录] {p}")

    def _remove_shred_selected(self) -> None:
        idxs = list(self.shred_listbox.curselection())
        for idx in reversed(idxs):
            self.shred_listbox.delete(idx)
            del self._shred_targets[idx]

    def _clear_shred_list(self) -> None:
        self.shred_listbox.delete(0, "end")
        self._shred_targets.clear()

    # ------------------------------------------------------------------
    # 任务调度与执行
    # ------------------------------------------------------------------
    def _elevate_self(self) -> None:
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showinfo("提权提示", "未能获取管理员权限（可能已被取消）。")

    def _open_win_reset(self) -> None:
        ok, msg = open_windows_recovery_settings()
        self._append_log(msg)
        if not ok:
            messagebox.showerror("无法打开", msg)

    def _set_busy(self, busy: bool) -> None:
        self._is_busy = busy
        state = "disabled" if busy else "normal"
        self.btn_run_one_stop.configure(state=state)
        self.btn_run_free_wipe.configure(state=state)
        self.btn_run_shred.configure(state=state)
        self.btn_sys_harden.configure(state=state)
        self.btn_cancel.configure(state="normal" if busy else "disabled")

    def _run_background(self, task_name: str, worker: Callable[[], None]) -> None:
        if self._is_busy:
            messagebox.showinfo("任务进行中", "当前已有擦除任务在运行，请等待完成或先取消。")
            return
        self._cancel_event.clear()
        self._set_busy(True)
        self.progress_var.set(0.0)
        self.lbl_phase.configure(text=f"正在执行：{task_name}...")
        self.lbl_metrics.configure(text="")
        self._append_log(f"=== 开始任务：{task_name} ===")

        def _runner() -> None:
            try:
                worker()
                self._ui_queue.put(("done", task_name))
            except WipeCancelledError:
                self._ui_queue.put(("cancelled", task_name))
            except Exception as exc:
                self._ui_queue.put(("error", f"{task_name} 出错: {exc}"))

        self._worker_thread = threading.Thread(target=_runner, daemon=True)
        self._worker_thread.start()

    def _cancel_current_task(self) -> None:
        if self._is_busy:
            self._cancel_event.set()
            self._append_log("正在安全中止任务并清理临时占位文件，请稍候...")
            self.btn_cancel.configure(state="disabled")

    def _emit_progress(self, prog: WipeProgress) -> None:
        self._ui_queue.put(("progress", prog))

    def _emit_log(self, text: str) -> None:
        self._ui_queue.put(("log", text))

    def _append_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _poll_ui_queue(self) -> None:
        try:
            while True:
                kind, payload = self._ui_queue.get_nowait()
                if kind == "progress" and isinstance(payload, WipeProgress):
                    self.progress_var.set(payload.percent)
                    self.lbl_phase.configure(text=f"{payload.phase}：{payload.message}")
                    if payload.speed_bps > 0:
                        speed_mb = payload.speed_bps / (1024 * 1024)
                        eta_s = int(payload.eta_seconds)
                        m, s = divmod(eta_s, 60)
                        self.lbl_metrics.configure(
                            text=f"{payload.percent:.1f}%  |  {speed_mb:.1f} MB/s  |  预计剩余 {m:02d}:{s:02d}"
                        )
                    else:
                        self.lbl_metrics.configure(text=f"{payload.percent:.1f}%")
                elif kind == "log":
                    self._append_log(str(payload))
                elif kind == "done":
                    self._set_busy(False)
                    self.progress_var.set(100.0)
                    self.lbl_phase.configure(text=f"已完成：{payload}")
                    self._append_log(f"=== 任务完成：{payload} ===")
                    self._refresh_privacy_scan()
                    self._refresh_drives()
                    self._refresh_audit()
                elif kind == "cancelled":
                    self._set_busy(False)
                    self.progress_var.set(0.0)
                    self.lbl_phase.configure(text=f"已安全取消：{payload}")
                    self._append_log(f"=== 已取消并释放临时空间：{payload} ===")
                    self._refresh_drives()
                elif kind == "error":
                    self._set_busy(False)
                    self.lbl_phase.configure(text="任务出现异常")
                    self._append_log(f"[错误] {payload}")
                    messagebox.showerror("执行异常", str(payload))
        except queue.Empty:
            pass
        self.root.after(80, self._poll_ui_queue)

    # ------------------------------------------------------------------
    # 四大任务触发入口
    # ------------------------------------------------------------------
    def _run_selected_system_hardening(
        self,
        do_recycle: bool,
        do_vss: bool,
        do_usn: bool,
        do_hiber: bool,
        do_pagefile: bool,
        do_clip_dns: bool,
        drive_letters: list[str],
    ) -> None:
        if do_recycle:
            _, msg = empty_recycle_bin()
            self._emit_log(msg)
        if do_vss:
            _, msg = delete_shadow_copies()
            self._emit_log(msg)
        if do_usn:
            for dl in drive_letters:
                _, msg = purge_usn_journal(dl)
                self._emit_log(msg)
        if do_hiber:
            _, msg = disable_hibernation()
            self._emit_log(msg)
        if do_pagefile:
            _, msg = enable_clear_pagefile_at_shutdown()
            self._emit_log(msg)
        if do_clip_dns:
            _, msg = flush_dns_and_clipboard()
            self._emit_log(msg)

    def _start_one_stop_cleanup(self) -> None:
        selected_items = [
            it
            for it in self._privacy_items
            if self._privacy_vars.get(it.item_id) and self._privacy_vars[it.item_id].get()
        ]
        running = detect_running_browsers()
        if running:
            proceed = messagebox.askyesno(
                "检测到软件正在运行",
                f"以下软件当前正在运行：{', '.join(running)}\n"
                "若不关闭，其正在占用的数据文件可能无法彻底粉碎。\n\n是否仍继续执行？",
            )
            if not proceed:
                return

        total_files = sum(it.file_count for it in selected_items)
        total_bytes = sum(it.size_bytes for it in selected_items)
        has_backup_warn = any(it.requires_backup_warning for it in selected_items)
        warn_extra = (
            "\n\n⚠ 注意：您勾选了包含密钥/聊天记录/个人目录的高敏项目，请确认已迁移至新电脑！"
            if has_backup_warn
            else ""
        )

        ok = messagebox.askyesno(
            "不可逆粉碎确认",
            f"即将永久粉碎 {len(selected_items)} 项隐私数据（共 {total_files} 个文件，{format_bytes(total_bytes)}），"
            f"并执行所选系统防恢复加固。{warn_extra}\n\n数据一经粉碎将无法恢复，确定继续？",
        )
        if not ok:
            return

        method = WipeMethod(self.one_stop_method_var.get())
        do_recycle = self.var_sys_recycle.get()
        do_vss = self.var_sys_vss.get()
        do_usn = self.var_sys_usn.get()
        do_hiber = self.var_sys_hiber.get()
        do_pagefile = self.var_sys_pagefile.get()
        do_clip_dns = self.var_sys_clip_dns.get()
        fixed_letters = [d.letter for d in self._drives if d.drive_type == "Fixed"]

        def _worker() -> None:
            all_paths = [p for it in selected_items for p in it.paths]
            if all_paths:
                res = shred_paths(
                    all_paths,
                    method=method,
                    cancel_event=self._cancel_event,
                    progress_cb=self._emit_progress,
                )
                self._emit_log(res.summary)
                for err in res.errors[:10]:
                    self._emit_log(f"  [跳过] {err}")

            self._run_selected_system_hardening(
                do_recycle, do_vss, do_usn, do_hiber, do_pagefile, do_clip_dns, fixed_letters
            )

        self._run_background("一站式隐私粉碎与系统加固", _worker)

    def _start_free_space_wipe(self) -> None:
        selected_drives = [
            d for d in self._drives if self._drive_vars.get(d.letter) and self._drive_vars[d.letter].get()
        ]
        if not selected_drives:
            messagebox.showinfo("未选择分区", "请至少勾选一个需要擦除空闲空间的磁盘分区。")
            return

        total_free = sum(d.free_bytes for d in selected_drives)
        names = ", ".join(f"{d.letter}:" for d in selected_drives)
        ok = messagebox.askyesno(
            "确认开始深度防恢复擦除",
            f"即将对分区 [{names}] 的空闲空间进行覆写（总待覆写约 {format_bytes(total_free)}）。\n\n"
            "• 现有系统与文件不会被删除\n"
            "• 写入期间磁盘可用空间会短暂减少，完成后自动完整恢复\n"
            "• SSD 分区将在覆写后自动执行 TRIM 物理擦除\n\n是否开始？",
        )
        if not ok:
            return

        method = WipeMethod(self.free_method_var.get())
        scrub_mft = self.var_scrub_mft.get()
        auto_trim = self.var_auto_trim.get()
        wipe_vss_usn = self.var_wipe_vss_usn.get()

        def _worker() -> None:
            if wipe_vss_usn:
                _, vmsg = delete_shadow_copies()
                self._emit_log(vmsg)
                for d in selected_drives:
                    if d.filesystem.upper() == "NTFS":
                        _, umsg = purge_usn_journal(d.letter)
                        self._emit_log(umsg)

            for d in selected_drives:
                res = wipe_free_space(
                    d.mount_point,
                    method=method,
                    is_system_drive=d.is_system,
                    is_ssd=(d.is_ssd and auto_trim),
                    scrub_mft=(scrub_mft and d.filesystem.upper() == "NTFS"),
                    cancel_event=self._cancel_event,
                    progress_cb=self._emit_progress,
                )
                self._emit_log(res.summary)
                for det in res.details:
                    self._emit_log(f"  • {det}")
                for err in res.errors:
                    self._emit_log(f"  [提示] {err}")

        self._run_background(f"磁盘空闲空间防恢复擦除 ({names})", _worker)

    def _start_custom_shred(self) -> None:
        if not self._shred_targets:
            messagebox.showinfo("列表为空", "请先添加需要彻底粉碎的文件或文件夹。")
            return
        targets = list(self._shred_targets)
        ok = messagebox.askyesno(
            "永久粉碎确认",
            f"确定要彻底粉碎列表中的 {len(targets)} 个文件/目录吗？\n\n"
            "此操作会覆写磁盘扇区并混淆文件名，完成后无法通过任何恢复工具找回！",
        )
        if not ok:
            return
        method = WipeMethod(self.shred_method_var.get())

        def _worker() -> None:
            res = shred_paths(
                targets,
                method=method,
                cancel_event=self._cancel_event,
                progress_cb=self._emit_progress,
            )
            self._emit_log(res.summary)
            for err in res.errors[:10]:
                self._emit_log(f"  [跳过] {err}")
            self._ui_queue.put(("log", "提示：如需抹除历史碎片痕迹，建议再去「2. 重置后防恢复深擦」擦除空闲空间。"))

        self._clear_shred_list()
        self._run_background("自定义文件强力粉碎", _worker)

    def _start_system_hardening_only(self) -> None:
        fixed_letters = [d.letter for d in self._drives if d.drive_type == "Fixed"]

        def _worker() -> None:
            self._run_selected_system_hardening(
                True, True, True, True, True, True, fixed_letters
            )

        self._run_background("系统级防恢复加固", _worker)

    def _on_close(self) -> None:
        if self._is_busy:
            if not messagebox.askyesno(
                "任务运行中", "当前仍有擦除任务正在执行，强制退出将中止任务并清理临时文件。确认退出？"
            ):
                return
            self._cancel_event.set()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def launch_gui() -> None:
    app = CleanSlateApp()
    app.run()
