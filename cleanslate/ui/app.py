"""CleanSlate 极简现代桌面图形界面。

采用左侧导航栏 + 单焦距卡片工作区 + 可折叠状态日志抽屉设计：
1. 换机清理：隐私痕迹扫描、系统级加固开关与一键安全粉碎
2. 防恢复深擦：仅覆写空闲空间 / MFT 残留 / SSD TRIM，不触碰现有文件
3. 文件粉碎：自定义文件/目录强力销毁与资源管理器右键菜单集成
4. 体检与证书：整机防恢复状态检查、Windows 重置联动与 SHA-256 审计证书导出
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable

from .. import __app_name__, __version__
from ..audit_report import ErasureReport
from ..context_menu import (
    install_context_menu,
    is_context_menu_installed,
    uninstall_context_menu,
)
from ..disk_info import DriveInfo, format_bytes, list_drives
from ..privacy_scanner import (
    PrivacyItem,
    detect_running_browsers,
    scan_privacy_items,
)
from ..safety import is_admin, is_protected_path, relaunch_as_admin
from ..system_reset import (
    open_windows_recovery_settings,
    run_presale_audit,
)
from ..wipe_engine import (
    WipeCancelledError,
    WipeMethod,
    WipeProgress,
    clean_explorer_mru_traces,
    delete_shadow_copies,
    disable_hibernation,
    empty_recycle_bin,
    enable_clear_pagefile_at_shutdown,
    flush_dns_and_clipboard,
    is_multipass_ssd_warning,
    purge_usn_journal,
    shred_paths,
    wipe_free_space,
)
from .theme import COLORS, FONT_FAMILY, apply_theme, enable_high_dpi
from .widgets import (
    DiskSpaceBar,
    ModernCheck,
    ModernProgressBar,
    PillButton,
    SegmentedControl,
    ToggleSwitch,
)

_METHOD_SHORT_OPTIONS: list[tuple[str, str]] = [
    (WipeMethod.ZERO.value, "极速清零 (推荐)"),
    (WipeMethod.RANDOM.value, "高熵随机"),
    (WipeMethod.DOD_3PASS.value, "DoD 3轮"),
    (WipeMethod.SCHNEIER_7PASS.value, "Schneier 7轮"),
]


class CleanScrollArea(tk.Frame):
    """极简无边框垂直滚动区域。"""

    def __init__(self, master: tk.Misc, bg: str = COLORS["bg"]) -> None:
        super().__init__(master, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, borderwidth=0)
        self.scrollbar = ttk.Scrollbar(
            self, orient="vertical", command=self.canvas.yview, style="Clean.Vertical.TScrollbar"
        )
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y", padx=(4, 0))

        self.inner.bind("<Configure>", self._on_inner_cfg)
        self.canvas.bind("<Configure>", self._on_canvas_cfg)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

    def _on_inner_cfg(self, _e: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_cfg(self, e: tk.Event) -> None:
        self.canvas.itemconfigure(self._win_id, width=e.width)

    def _on_wheel(self, e: tk.Event) -> None:
        delta = int(-1 * (e.delta / 120)) if e.delta else 0
        if delta:
            self.canvas.yview_scroll(delta, "units")

    def _bind_wheel(self, _e: tk.Event) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)

    def _unbind_wheel(self, _e: tk.Event) -> None:
        self.canvas.unbind_all("<MouseWheel>")


class CleanSlateApp:
    """CleanSlate 极简主窗口控制器。"""

    def __init__(self, initial_shred_paths: list[Path] | None = None) -> None:
        enable_high_dpi()
        self.root = tk.Tk()
        self.root.title(f"{__app_name__} · 换机防数据恢复")
        self.root.geometry("1080x740")
        self.root.minsize(920, 640)
        apply_theme(self.root)

        self._ui_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._cancel_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._is_busy = False
        self._log_visible = False
        self._report = ErasureReport()
        self._report_lock = threading.Lock()

        # 数据状态
        self._privacy_items: list[PrivacyItem] = []
        self._privacy_vars: dict[str, tk.BooleanVar] = {}
        self._drives: list[DriveInfo] = []
        self._drive_vars: dict[str, tk.BooleanVar] = {}
        self._shred_targets: list[Path] = []
        self._active_nav = "one_stop"
        self._nav_widgets: dict[str, tuple[tk.Frame, tk.Frame, tk.Label, tk.Label]] = {}
        self._pages: dict[str, tk.Frame] = {}

        self._build_shell()
        self._refresh_privacy_scan()
        self._refresh_drives()
        self._refresh_audit()

        if initial_shred_paths:
            self._load_initial_shred_paths(initial_shred_paths)

        self.root.after(80, self._poll_ui_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------
    # 整体外壳（左侧边栏 + 右侧主舞台 + 底部极简状态条）
    # ------------------------------------------------------------------
    def _build_shell(self) -> None:
        root_row = tk.Frame(self.root, bg=COLORS["bg"])
        root_row.pack(fill="both", expand=True)

        # 1. 左侧纯白导航栏
        sidebar = tk.Frame(root_row, bg=COLORS["sidebar"], width=224)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        # 1px 右分割线
        tk.Frame(root_row, bg=COLORS["border"], width=1).pack(side="left", fill="y")

        # 品牌标识区
        brand = tk.Frame(sidebar, bg=COLORS["sidebar"], padx=20, pady=24)
        brand.pack(fill="x")
        brand_top = tk.Frame(brand, bg=COLORS["sidebar"])
        brand_top.pack(fill="x")
        tk.Label(
            brand_top,
            text="🛡",
            bg=COLORS["primary_soft"],
            fg=COLORS["primary"],
            font=(FONT_FAMILY, 14),
            padx=8,
            pady=4,
        ).pack(side="left")
        brand_txt = tk.Frame(brand_top, bg=COLORS["sidebar"], padx=10)
        brand_txt.pack(side="left")
        tk.Label(
            brand_txt,
            text="CleanSlate",
            bg=COLORS["sidebar"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 13, "bold"),
        ).pack(anchor="w")
        tk.Label(
            brand_txt,
            text=f"净盘护卫 v{__version__}",
            bg=COLORS["sidebar"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 8),
        ).pack(anchor="w")

        # 导航菜单项
        nav_wrap = tk.Frame(sidebar, bg=COLORS["sidebar"], padx=12)
        nav_wrap.pack(fill="x", pady=(4, 0))

        nav_defs = [
            ("one_stop", "✦  换机清理", "隐私粉碎与系统加固"),
            ("post_reset", "◈  防恢复深擦", "重置后擦除空闲空间"),
            ("shredder", "✕  文件粉碎机", "定向彻底销毁文件"),
            ("audit", "✓  体检与证书", "状态审计与重置指引"),
        ]
        for key, title, sub in nav_defs:
            self._create_nav_item(nav_wrap, key, title, sub)

        # 侧边栏底部：权限状态 + 导出证书
        sb_footer = tk.Frame(sidebar, bg=COLORS["sidebar"], padx=16, pady=18)
        sb_footer.pack(side="bottom", fill="x")

        admin_ok = is_admin()
        if admin_ok:
            pill = tk.Label(
                sb_footer,
                text="● 管理员权限已就绪",
                bg=COLORS["success_soft"],
                fg=COLORS["success"],
                font=(FONT_FAMILY, 9, "bold"),
                pady=7,
            )
            pill.pack(fill="x", pady=(0, 8))
        else:
            PillButton(
                sb_footer,
                text="⚠ 获取管理员权限",
                variant="secondary",
                width=190,
                height=34,
                font_size=9,
                command=self._elevate_self,
                bg_parent=COLORS["sidebar"],
            ).pack(fill="x", pady=(0, 8))

        PillButton(
            sb_footer,
            text="导出审计证书",
            variant="ghost",
            width=190,
            height=34,
            font_size=9,
            bold=False,
            command=self._export_report_dialog,
            bg_parent=COLORS["sidebar"],
        ).pack(fill="x")

        # 2. 右侧工作区 + 底部状态条
        right_col = tk.Frame(root_row, bg=COLORS["bg"])
        right_col.pack(side="left", fill="both", expand=True)

        self.stage = tk.Frame(right_col, bg=COLORS["bg"])
        self.stage.pack(fill="both", expand=True)

        # 构建四个独立页面
        self._pages["one_stop"] = self._build_page_one_stop(self.stage)
        self._pages["post_reset"] = self._build_page_post_reset(self.stage)
        self._pages["shredder"] = self._build_page_shredder(self.stage)
        self._pages["audit"] = self._build_page_audit(self.stage)

        self._switch_page("one_stop")

        # 3. 底部极简状态条 + 可折叠详情日志
        tk.Frame(right_col, bg=COLORS["border"], height=1).pack(fill="x")
        self.status_bar = tk.Frame(right_col, bg=COLORS["sidebar"], padx=24, pady=10)
        self.status_bar.pack(fill="x")

        self.lbl_phase = tk.Label(
            self.status_bar,
            text="就绪",
            bg=COLORS["sidebar"],
            fg=COLORS["text_secondary"],
            font=(FONT_FAMILY, 9, "bold"),
            anchor="w",
        )
        self.lbl_phase.pack(side="left")

        self.lbl_metrics = tk.Label(
            self.status_bar,
            text="",
            bg=COLORS["sidebar"],
            fg=COLORS["primary"],
            font=(FONT_FAMILY, 9),
            padx=12,
        )
        self.lbl_metrics.pack(side="left")

        self.btn_log_toggle = PillButton(
            self.status_bar,
            text="详情日志 ▾",
            variant="ghost",
            width=92,
            height=30,
            font_size=9,
            bold=False,
            command=self._toggle_log_drawer,
            bg_parent=COLORS["sidebar"],
        )
        self.btn_log_toggle.pack(side="right", padx=(6, 0))

        self.btn_cancel = PillButton(
            self.status_bar,
            text="取消任务",
            variant="danger",
            width=88,
            height=30,
            font_size=9,
            command=self._cancel_current_task,
            bg_parent=COLORS["sidebar"],
        )
        self.btn_cancel.configure_state("disabled")
        self.btn_cancel.pack(side="right", padx=(10, 0))

        self.progressbar = ModernProgressBar(
            self.status_bar, height=8, bg_parent=COLORS["sidebar"]
        )
        self.progressbar.pack(side="right", fill="x", expand=True, padx=(16, 8))

        # 折叠日志抽屉（默认隐藏）
        self.log_drawer = tk.Frame(right_col, bg=COLORS["card_subtle"], padx=24, pady=8)
        self.log_text = tk.Text(
            self.log_drawer,
            height=6,
            bg=COLORS["card_subtle"],
            fg=COLORS["text_secondary"],
            relief="flat",
            borderwidth=0,
            font=("Consolas", 9),
            state="disabled",
        )
        self.log_text.pack(fill="x")

    def _create_nav_item(self, parent: tk.Misc, key: str, title: str, sub: str) -> None:
        wrap = tk.Frame(parent, bg=COLORS["sidebar"], cursor="hand2")
        wrap.pack(fill="x", pady=3)

        indicator = tk.Frame(wrap, bg=COLORS["sidebar"], width=4)
        indicator.pack(side="left", fill="y", pady=6)

        inner = tk.Frame(wrap, bg=COLORS["sidebar"], padx=12, pady=9)
        inner.pack(side="left", fill="both", expand=True)

        lbl_t = tk.Label(
            inner,
            text=title,
            bg=COLORS["sidebar"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
            anchor="w",
        )
        lbl_t.pack(fill="x")
        lbl_s = tk.Label(
            inner,
            text=sub,
            bg=COLORS["sidebar"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 8),
            anchor="w",
        )
        lbl_s.pack(fill="x", pady=(1, 0))

        for w in (wrap, indicator, inner, lbl_t, lbl_s):
            w.bind("<Button-1>", lambda _e, k=key: self._switch_page(k))

        self._nav_widgets[key] = (wrap, inner, lbl_t, lbl_s)
        # 把 indicator 单独绑定属性便于刷新
        wrap._indicator = indicator  # type: ignore[attr-defined]

    def _switch_page(self, key: str) -> None:
        self._active_nav = key
        for k, page in self._pages.items():
            if k == key:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()

        for k, (wrap, inner, lbl_t, lbl_s) in self._nav_widgets.items():
            ind: tk.Frame = wrap._indicator  # type: ignore[attr-defined]
            if k == key:
                bg = COLORS["primary_soft"]
                wrap.configure(bg=bg)
                inner.configure(bg=bg)
                ind.configure(bg=COLORS["primary"])
                lbl_t.configure(bg=bg, fg=COLORS["primary"])
                lbl_s.configure(bg=bg, fg=COLORS["text_secondary"])
            else:
                bg = COLORS["sidebar"]
                wrap.configure(bg=bg)
                inner.configure(bg=bg)
                ind.configure(bg=bg)
                lbl_t.configure(bg=bg, fg=COLORS["text"])
                lbl_s.configure(bg=bg, fg=COLORS["text_muted"])

    def _make_card(self, parent: tk.Misc, padx: int = 18, pady: int = 14) -> tk.Frame:
        outer = tk.Frame(
            parent,
            bg=COLORS["card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=padx,
            pady=pady,
        )
        return outer

    def _make_page_header(
        self,
        parent: tk.Misc,
        title: str,
        subtitle: str,
        action_text: str | None = None,
        action_cmd: Callable[[], None] | None = None,
    ) -> tk.Frame:
        head = tk.Frame(parent, bg=COLORS["bg"])
        head.pack(fill="x", pady=(0, 16))
        left = tk.Frame(head, bg=COLORS["bg"])
        left.pack(side="left", fill="x", expand=True)
        tk.Label(
            left,
            text=title,
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 18, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left,
            text=subtitle,
            bg=COLORS["bg"],
            fg=COLORS["text_secondary"],
            font=(FONT_FAMILY, 9),
        ).pack(anchor="w", pady=(3, 0))
        if action_text and action_cmd:
            PillButton(
                head,
                text=action_text,
                variant="secondary",
                height=34,
                font_size=9,
                command=action_cmd,
                bg_parent=COLORS["bg"],
            ).pack(side="right", anchor="s")
        return head

    # ------------------------------------------------------------------
    # Page 1: 一站式换机清理
    # ------------------------------------------------------------------
    def _build_page_one_stop(self, parent: tk.Misc) -> tk.Frame:
        page = tk.Frame(parent, bg=COLORS["bg"], padx=28, pady=22)
        self._make_page_header(
            page,
            "一站式换机清理",
            "自动扫描浏览器密码、密钥与系统痕迹并安全粉碎，不损坏操作系统",
            action_text="↻ 重新扫描",
            action_cmd=self._refresh_privacy_scan,
        )

        # 顶部摘要 + 算法分段选择器卡片
        top_card = self._make_card(page, padx=18, pady=12)
        top_card.pack(fill="x", pady=(0, 12))

        self.lbl_one_stop_summary = tk.Label(
            top_card,
            text="正在扫描隐私残留...",
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        )
        self.lbl_one_stop_summary.pack(side="left")

        self.one_stop_method_var = tk.StringVar(value=WipeMethod.RANDOM.value)
        SegmentedControl(
            top_card,
            _METHOD_SHORT_OPTIONS,
            self.one_stop_method_var,
        ).pack(side="right")

        # 中间主内容区（左侧隐私列表 + 右侧/底部紧凑加固）
        split = tk.Frame(page, bg=COLORS["bg"])
        split.pack(fill="both", expand=True)

        # 隐私列表滚动区
        list_card = self._make_card(split, padx=14, pady=12)
        list_card.pack(side="left", fill="both", expand=True, padx=(0, 12))

        l_head = tk.Frame(list_card, bg=COLORS["card"])
        l_head.pack(fill="x", pady=(0, 8))
        tk.Label(
            l_head,
            text="隐私与敏感数据",
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(side="left")
        tk.Label(
            l_head,
            text="聊天软件与个人目录默认不勾选，请确认已迁移后再选",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 8),
        ).pack(side="right")

        self.privacy_scroll = CleanScrollArea(list_card, bg=COLORS["card"])
        self.privacy_scroll.pack(fill="both", expand=True)

        # 右侧系统加固开关卡片（宽敞清爽）
        sys_card = self._make_card(split, padx=18, pady=16)
        sys_card.configure(width=285)
        sys_card.pack(side="right", fill="y")
        sys_card.pack_propagate(False)

        tk.Label(
            sys_card,
            text="系统防恢复加固",
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 11, "bold"),
        ).pack(anchor="w", pady=(0, 10))

        self.var_sys_recycle = tk.BooleanVar(value=True)
        self.var_sys_vss = tk.BooleanVar(value=True)
        self.var_sys_usn = tk.BooleanVar(value=True)
        self.var_sys_mru = tk.BooleanVar(value=True)
        self.var_sys_hiber = tk.BooleanVar(value=True)
        self.var_sys_pagefile = tk.BooleanVar(value=True)
        self.var_sys_clip_dns = tk.BooleanVar(value=True)

        toggles = [
            (self.var_sys_recycle, "清空回收站"),
            (self.var_sys_vss, "删除卷影副本 (VSS)"),
            (self.var_sys_usn, "清除 NTFS USN 日志"),
            (self.var_sys_mru, "清理注册表历史 (MRU)"),
            (self.var_sys_hiber, "删除休眠内存快照"),
            (self.var_sys_pagefile, "关机清零虚拟内存"),
            (self.var_sys_clip_dns, "清空剪贴板与 DNS"),
        ]
        for var, label in toggles:
            row = tk.Frame(sys_card, bg=COLORS["card"])
            row.pack(fill="x", pady=5)
            tk.Label(
                row,
                text=label,
                bg=COLORS["card"],
                fg=COLORS["text_secondary"],
                font=(FONT_FAMILY, 9),
            ).pack(side="left")
            ToggleSwitch(row, var, bg_parent=COLORS["card"]).pack(side="right")

        spacer = tk.Frame(sys_card, bg=COLORS["card"])
        spacer.pack(fill="both", expand=True)

        self.btn_run_one_stop = PillButton(
            sys_card,
            text="安全粉碎并加固系统",
            variant="danger",
            width=245,
            height=42,
            command=self._start_one_stop_cleanup,
            bg_parent=COLORS["card"],
        )
        self.btn_run_one_stop.pack(fill="x", pady=(10, 8))

        PillButton(
            sys_card,
            text="前往深擦空闲空间 →",
            variant="ghost",
            width=245,
            height=32,
            font_size=9,
            bold=False,
            command=lambda: self._switch_page("post_reset"),
            bg_parent=COLORS["card"],
        ).pack(fill="x")

        return page

    # ------------------------------------------------------------------
    # Page 2: 重置后防恢复深擦
    # ------------------------------------------------------------------
    def _build_page_post_reset(self, parent: tk.Misc) -> tk.Frame:
        page = tk.Frame(parent, bg=COLORS["bg"], padx=28, pady=22)
        self._make_page_header(
            page,
            "重置后防恢复深擦",
            "仅向已删除数据所在的空闲扇区写入覆盖流并触发 SSD TRIM，绝不删除现有文件",
            action_text="↻ 刷新磁盘",
            action_cmd=self._refresh_drives,
        )

        # 绿色安全承诺条
        safe_banner = tk.Frame(
            page,
            bg=COLORS["success_soft"],
            padx=16,
            pady=10,
        )
        safe_banner.pack(fill="x", pady=(0, 12))
        tk.Label(
            safe_banner,
            text="✓  安全承诺：适合在「Windows 重置此电脑」后或删完文件后运行。现有系统、软件与文件完全不受影响。",
            bg=COLORS["success_soft"],
            fg=COLORS["success"],
            font=(FONT_FAMILY, 9, "bold"),
        ).pack(anchor="w")

        # 磁盘分区滚动列表
        self.drive_scroll = CleanScrollArea(page, bg=COLORS["bg"])
        self.drive_scroll.pack(fill="both", expand=True, pady=(0, 12))

        # 底部控制卡片
        ctrl = self._make_card(page, padx=18, pady=14)
        ctrl.pack(fill="x")

        row1 = tk.Frame(ctrl, bg=COLORS["card"])
        row1.pack(fill="x", pady=(0, 12))
        tk.Label(
            row1,
            text="覆写强度",
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(side="left", padx=(0, 12))

        self.free_method_var = tk.StringVar(value=WipeMethod.ZERO.value)
        SegmentedControl(
            row1,
            _METHOD_SHORT_OPTIONS,
            self.free_method_var,
        ).pack(side="left")

        self.btn_run_free_wipe = PillButton(
            row1,
            text="开始深度防恢复擦除",
            variant="primary",
            width=190,
            height=40,
            command=self._start_free_space_wipe,
            bg_parent=COLORS["card"],
        )
        self.btn_run_free_wipe.pack(side="right")

        row2 = tk.Frame(ctrl, bg=COLORS["card"])
        row2.pack(fill="x")

        self.var_scrub_mft = tk.BooleanVar(value=True)
        self.var_auto_trim = tk.BooleanVar(value=True)
        self.var_wipe_vss_usn = tk.BooleanVar(value=True)

        for var, txt in (
            (self.var_scrub_mft, "刷写 NTFS MFT 残留槽位"),
            (self.var_auto_trim, "SSD 自动 TRIM 物理回收"),
            (self.var_wipe_vss_usn, "同步清除卷影与 USN 日志"),
        ):
            item_box = tk.Frame(row2, bg=COLORS["card"])
            item_box.pack(side="left", padx=(0, 22))
            ToggleSwitch(item_box, var, bg_parent=COLORS["card"]).pack(side="left")
            tk.Label(
                item_box,
                text=txt,
                bg=COLORS["card"],
                fg=COLORS["text_secondary"],
                font=(FONT_FAMILY, 9),
                padx=8,
            ).pack(side="left")

        return page

    # ------------------------------------------------------------------
    # Page 3: 文件强力粉碎机
    # ------------------------------------------------------------------
    def _build_page_shredder(self, parent: tk.Misc) -> tk.Frame:
        page = tk.Frame(parent, bg=COLORS["bg"], padx=28, pady=22)
        self._make_page_header(
            page,
            "文件强力粉碎机",
            "覆写文件内容、清除 NTFS 备用数据流 (ADS) 并混淆重命名，确保无法还原",
            action_text=self._ctx_menu_button_text(),
            action_cmd=self._toggle_context_menu,
        )
        # 保存顶部操作按钮引用以便刷新文字
        self.btn_ctx_menu = page.winfo_children()[0].winfo_children()[-1]

        card = self._make_card(page, padx=18, pady=16)
        card.pack(fill="both", expand=True)

        toolbar = tk.Frame(card, bg=COLORS["card"])
        toolbar.pack(fill="x", pady=(0, 12))

        PillButton(
            toolbar,
            text="+ 添加文件",
            variant="secondary",
            width=116,
            height=34,
            font_size=9,
            command=self._add_shred_files,
            bg_parent=COLORS["card"],
        ).pack(side="left", padx=(0, 8))
        PillButton(
            toolbar,
            text="+ 添加文件夹",
            variant="secondary",
            width=126,
            height=34,
            font_size=9,
            command=self._add_shred_folder,
            bg_parent=COLORS["card"],
        ).pack(side="left", padx=(0, 8))
        PillButton(
            toolbar,
            text="清空列表",
            variant="ghost",
            width=88,
            height=34,
            font_size=9,
            bold=False,
            command=self._clear_shred_list,
            bg_parent=COLORS["card"],
        ).pack(side="left")

        self.lbl_shred_count = tk.Label(
            toolbar,
            text="0 项待粉碎",
            bg=COLORS["card"],
            fg=COLORS["text_muted"],
            font=(FONT_FAMILY, 9),
        )
        self.lbl_shred_count.pack(side="right")

        self.shred_scroll = CleanScrollArea(card, bg=COLORS["card_subtle"])
        self.shred_scroll.pack(fill="both", expand=True, pady=(0, 14))

        bottom = tk.Frame(card, bg=COLORS["card"])
        bottom.pack(fill="x")

        self.shred_method_var = tk.StringVar(value=WipeMethod.RANDOM.value)
        SegmentedControl(
            bottom,
            _METHOD_SHORT_OPTIONS,
            self.shred_method_var,
        ).pack(side="left")

        self.btn_run_shred = PillButton(
            bottom,
            text="彻底粉碎以上项目",
            variant="danger",
            width=176,
            height=40,
            command=self._start_custom_shred,
            bg_parent=COLORS["card"],
        )
        self.btn_run_shred.pack(side="right")

        self._render_shred_list()
        return page

    # ------------------------------------------------------------------
    # Page 4: 换机体检与系统重置
    # ------------------------------------------------------------------
    def _build_page_audit(self, parent: tk.Misc) -> tk.Frame:
        page = tk.Frame(parent, bg=COLORS["bg"], padx=28, pady=22)
        self._make_page_header(
            page,
            "换机体检与审计证书",
            "检查影响防恢复的关键系统配置，联动 Windows 重置并导出 SHA-256 擦除证书",
            action_text="↻ 重新体检",
            action_cmd=self._refresh_audit,
        )

        # 体检结果卡片
        audit_card = self._make_card(page, padx=18, pady=14)
        audit_card.pack(fill="both", expand=True, pady=(0, 12))

        self.audit_scroll = CleanScrollArea(audit_card, bg=COLORS["card"])
        self.audit_scroll.pack(fill="both", expand=True)

        # 操作按钮条
        act_row = tk.Frame(page, bg=COLORS["bg"])
        act_row.pack(fill="x", pady=(0, 12))

        PillButton(
            act_row,
            text="打开 Windows 重置此电脑",
            variant="primary",
            width=210,
            height=40,
            command=self._open_win_reset,
            bg_parent=COLORS["bg"],
        ).pack(side="left", padx=(0, 10))

        self.btn_sys_harden = PillButton(
            act_row,
            text="一键系统防恢复加固",
            variant="secondary",
            width=176,
            height=40,
            command=self._start_system_hardening_only,
            bg_parent=COLORS["bg"],
        )
        self.btn_sys_harden.pack(side="left", padx=(0, 10))

        PillButton(
            act_row,
            text="导出审计证书 (HTML/MD/JSON)",
            variant="secondary",
            width=220,
            height=40,
            command=self._export_report_dialog,
            bg_parent=COLORS["bg"],
        ).pack(side="left")

        # 极简三步换机卡片（替代纯文本大段落）
        sop_card = self._make_card(page, padx=18, pady=14)
        sop_card.pack(fill="x")

        tk.Label(
            sop_card,
            text="推荐换机三步法",
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=(FONT_FAMILY, 10, "bold"),
        ).pack(anchor="w", pady=(0, 10))

        steps_row = tk.Frame(sop_card, bg=COLORS["card"])
        steps_row.pack(fill="x")

        steps = [
            ("01 清理与加固", "在「换机清理」粉碎浏览器密码、密钥与微信等已迁移目录，清除卷影与注册表记录。"),
            ("02 重置系统", "打开 Windows「重置此电脑」→ 删除所有内容 → 更改设置中务必开启「清理数据」。"),
            ("03 重置后深擦", "进入新系统后运行「防恢复深擦」，对所有分区执行空闲覆写 + SSD TRIM，导出证书。"),
        ]
        for idx, (st_title, st_desc) in enumerate(steps):
            col = tk.Frame(steps_row, bg=COLORS["card_subtle"], padx=12, pady=10)
            col.pack(side="left", fill="both", expand=True, padx=(0 if idx == 0 else 8, 0))
            tk.Label(
                col,
                text=st_title,
                bg=COLORS["card_subtle"],
                fg=COLORS["primary"],
                font=(FONT_FAMILY, 9, "bold"),
            ).pack(anchor="w")
            tk.Label(
                col,
                text=st_desc,
                bg=COLORS["card_subtle"],
                fg=COLORS["text_secondary"],
                wraplength=220,
                justify="left",
                font=(FONT_FAMILY, 8),
            ).pack(anchor="w", pady=(4, 0))

        return page

    # ------------------------------------------------------------------
    # 数据刷新与渲染
    # ------------------------------------------------------------------
    def _refresh_privacy_scan(self) -> None:
        for child in self.privacy_scroll.inner.winfo_children():
            child.destroy()
        self._privacy_items = scan_privacy_items()
        self._privacy_vars.clear()

        if not self._privacy_items:
            tk.Label(
                self.privacy_scroll.inner,
                text="未检测到常见隐私痕迹或残留目录",
                bg=COLORS["card"],
                fg=COLORS["text_muted"],
                pady=40,
                font=(FONT_FAMILY, 10),
            ).pack()
            self._update_privacy_summary()
            return

        current_cat = None
        for item in self._privacy_items:
            if item.category != current_cat:
                current_cat = item.category
                tk.Label(
                    self.privacy_scroll.inner,
                    text=current_cat,
                    bg=COLORS["card"],
                    fg=COLORS["text_muted"],
                    font=(FONT_FAMILY, 9, "bold"),
                    pady=6,
                ).pack(anchor="w", padx=2, pady=(6, 2))

            row = tk.Frame(
                self.privacy_scroll.inner,
                bg=COLORS["card_subtle"],
                padx=12,
                pady=10,
            )
            row.pack(fill="x", padx=2, pady=3)

            var = tk.BooleanVar(value=item.default_selected)
            var.trace_add("write", lambda *_: self._update_privacy_summary())
            self._privacy_vars[item.item_id] = var

            chk = ModernCheck(row, var, bg_parent=COLORS["card_subtle"])
            chk.pack(side="left", anchor="n", pady=2)

            mid = tk.Frame(row, bg=COLORS["card_subtle"], padx=10)
            mid.pack(side="left", fill="x", expand=True)

            title_lbl = tk.Label(
                mid,
                text=item.name,
                bg=COLORS["card_subtle"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10, "bold"),
                cursor="hand2",
                anchor="w",
            )
            title_lbl.pack(fill="x")
            title_lbl.bind("<Button-1>", lambda _e, v=var: v.set(not v.get()))

            desc_lbl = tk.Label(
                mid,
                text=item.description,
                bg=COLORS["card_subtle"],
                fg=COLORS["text_secondary"],
                wraplength=390,
                justify="left",
                font=(FONT_FAMILY, 8),
                anchor="w",
            )
            desc_lbl.pack(fill="x", pady=(2, 0))

            right_meta = tk.Frame(row, bg=COLORS["card_subtle"])
            right_meta.pack(side="right", anchor="n")

            if item.requires_backup_warning:
                b_bg, b_fg, b_txt = COLORS["warning_soft"], COLORS["warning"], "需已备份"
            elif item.risk_level == "高":
                b_bg, b_fg, b_txt = COLORS["danger_soft"], COLORS["danger"], "高危隐私"
            else:
                b_bg, b_fg, b_txt = COLORS["primary_soft"], COLORS["primary"], "建议清理"

            tk.Label(
                right_meta,
                text=b_txt,
                bg=b_bg,
                fg=b_fg,
                padx=7,
                pady=2,
                font=(FONT_FAMILY, 8, "bold"),
            ).pack(anchor="e")
            tk.Label(
                right_meta,
                text=format_bytes(item.size_bytes),
                bg=COLORS["card_subtle"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 9, "bold"),
            ).pack(anchor="e", pady=(4, 0))

        self._update_privacy_summary()

    def _update_privacy_summary(self) -> None:
        selected = [
            it
            for it in self._privacy_items
            if self._privacy_vars.get(it.item_id) and self._privacy_vars[it.item_id].get()
        ]
        total_files = sum(it.file_count for it in selected)
        total_bytes = sum(it.size_bytes for it in selected)
        self.lbl_one_stop_summary.configure(
            text=f"已选 {len(selected)} 项  ·  {total_files} 个文件 ({format_bytes(total_bytes)})"
        )

    def _refresh_drives(self) -> None:
        for child in self.drive_scroll.inner.winfo_children():
            child.destroy()
        self._drives = list_drives(include_removable=True)
        self._drive_vars.clear()

        for d in self._drives:
            card = self._make_card(self.drive_scroll.inner, padx=16, pady=12)
            card.pack(fill="x", pady=4)

            var = tk.BooleanVar(value=(d.drive_type == "Fixed"))
            self._drive_vars[d.letter] = var

            top = tk.Frame(card, bg=COLORS["card"])
            top.pack(fill="x", pady=(0, 8))

            ModernCheck(top, var, bg_parent=COLORS["card"]).pack(side="left")

            title_lbl = tk.Label(
                top,
                text=f"  {d.letter}: 盘  ·  {d.label}",
                bg=COLORS["card"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 11, "bold"),
                cursor="hand2",
            )
            title_lbl.pack(side="left")
            title_lbl.bind("<Button-1>", lambda _e, v=var: v.set(not v.get()))

            # 紧凑徽章组
            badges = tk.Frame(top, bg=COLORS["card"])
            badges.pack(side="right")
            if d.is_system:
                tk.Label(
                    badges,
                    text="系统盘",
                    bg=COLORS["warning_soft"],
                    fg=COLORS["warning"],
                    padx=8,
                    pady=2,
                    font=(FONT_FAMILY, 8, "bold"),
                ).pack(side="left", padx=(0, 6))
            tk.Label(
                badges,
                text=f"{d.media_type} · {d.bus_type} · {d.filesystem}",
                bg=COLORS["primary_soft"],
                fg=COLORS["primary"],
                padx=8,
                pady=2,
                font=(FONT_FAMILY, 8, "bold"),
            ).pack(side="left")

            # 可视化容量条
            used_ratio = d.used_bytes / d.total_bytes if d.total_bytes > 0 else 0.0
            DiskSpaceBar(card, used_ratio, bg_parent=COLORS["card"]).pack(fill="x", pady=(0, 6))

            meta = tk.Frame(card, bg=COLORS["card"])
            meta.pack(fill="x")
            tk.Label(
                meta,
                text=f"待覆写空闲空间 {format_bytes(d.free_bytes)}  /  总容量 {format_bytes(d.total_bytes)}",
                bg=COLORS["card"],
                fg=COLORS["text_secondary"],
                font=(FONT_FAMILY, 9),
            ).pack(side="left")

            hw_str = d.disk_model if d.disk_model != "Unknown" else ""
            bl_str = (
                "BitLocker 已保护"
                if d.bitlocker_status in ("On", "1")
                else ("BitLocker 未开启" if d.bitlocker_status in ("Off", "0") else "")
            )
            right_note = "  ·  ".join(x for x in (hw_str, bl_str) if x)
            if right_note:
                tk.Label(
                    meta,
                    text=right_note,
                    bg=COLORS["card"],
                    fg=COLORS["text_muted"],
                    font=(FONT_FAMILY, 8),
                ).pack(side="right")

    def _refresh_audit(self) -> None:
        for child in self.audit_scroll.inner.winfo_children():
            child.destroy()
        for item in run_presale_audit():
            row = tk.Frame(self.audit_scroll.inner, bg=COLORS["card_subtle"], padx=12, pady=10)
            row.pack(fill="x", pady=4)

            is_ok = item.status == "OK"
            badge_bg = COLORS["success_soft"] if is_ok else COLORS["warning_soft"]
            badge_fg = COLORS["success"] if is_ok else COLORS["warning"]
            badge_txt = "✓ 正常" if is_ok else "! 建议处理"

            top = tk.Frame(row, bg=COLORS["card_subtle"])
            top.pack(fill="x")
            tk.Label(
                top,
                text=item.title,
                bg=COLORS["card_subtle"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 10, "bold"),
            ).pack(side="left")
            tk.Label(
                top,
                text=badge_txt,
                bg=badge_bg,
                fg=badge_fg,
                padx=8,
                pady=2,
                font=(FONT_FAMILY, 8, "bold"),
            ).pack(side="right")

            tk.Label(
                row,
                text=item.detail,
                bg=COLORS["card_subtle"],
                fg=COLORS["text_secondary"],
                wraplength=700,
                justify="left",
                font=(FONT_FAMILY, 9),
            ).pack(anchor="w", pady=(4, 0))

    # ------------------------------------------------------------------
    # 文件粉碎机列表管理
    # ------------------------------------------------------------------
    def _render_shred_list(self) -> None:
        for child in self.shred_scroll.inner.winfo_children():
            child.destroy()
        self.lbl_shred_count.configure(text=f"{len(self._shred_targets)} 项待粉碎")

        if not self._shred_targets:
            empty = tk.Frame(self.shred_scroll.inner, bg=COLORS["card_subtle"], pady=65)
            empty.pack(fill="both", expand=True)
            tk.Label(
                empty,
                text="暂无待粉碎项目",
                bg=COLORS["card_subtle"],
                fg=COLORS["text_secondary"],
                font=(FONT_FAMILY, 11, "bold"),
            ).pack()
            tk.Label(
                empty,
                text="点击左上角「添加文件 / 文件夹」，或集成右键菜单后直接在资源管理器右键调用",
                bg=COLORS["card_subtle"],
                fg=COLORS["text_muted"],
                font=(FONT_FAMILY, 9),
            ).pack(pady=(4, 0))
            return

        for p in self._shred_targets:
            row = tk.Frame(self.shred_scroll.inner, bg=COLORS["card"], padx=12, pady=8)
            row.pack(fill="x", padx=6, pady=3)
            icon = "📁" if p.is_dir() else "📄"
            tk.Label(
                row,
                text=f"{icon}  {p}",
                bg=COLORS["card"],
                fg=COLORS["text"],
                font=(FONT_FAMILY, 9),
                anchor="w",
            ).pack(side="left", fill="x", expand=True)
            PillButton(
                row,
                text="移除",
                variant="ghost",
                width=56,
                height=26,
                font_size=8,
                bold=False,
                command=lambda target=p: self._remove_shred_path(target),
                bg_parent=COLORS["card"],
            ).pack(side="right")

    def _add_shred_files(self) -> None:
        files = filedialog.askopenfilenames(title="选择要永久粉碎的文件")
        for f in files:
            p = Path(f)
            if is_protected_path(p):
                messagebox.showwarning("安全拦截", f"系统保护路径禁止加入粉碎列表：\n{p}")
                continue
            if p not in self._shred_targets:
                self._shred_targets.append(p)
        self._render_shred_list()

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
        self._render_shred_list()

    def _remove_shred_path(self, target: Path) -> None:
        if target in self._shred_targets:
            self._shred_targets.remove(target)
        self._render_shred_list()

    def _clear_shred_list(self) -> None:
        self._shred_targets.clear()
        self._render_shred_list()

    def _load_initial_shred_paths(self, paths: list[Path]) -> None:
        added = 0
        for raw in paths:
            p = Path(raw).resolve()
            if not p.exists():
                continue
            if is_protected_path(p):
                messagebox.showwarning("安全拦截", f"系统保护路径禁止粉碎：\n{p}")
                continue
            if p not in self._shred_targets:
                self._shred_targets.append(p)
                added += 1
        self._render_shred_list()
        if added > 0:
            self._switch_page("shredder")
            self._append_log(f"已预加载 {added} 个待粉碎项目，请确认后执行。")

    def _ctx_menu_button_text(self) -> str:
        return "✓ 已集成右键菜单" if is_context_menu_installed() else "+ 集成右键粉碎菜单"

    def _toggle_context_menu(self) -> None:
        if is_context_menu_installed():
            ok, msg = uninstall_context_menu()
        else:
            ok, msg = install_context_menu()
        self.btn_ctx_menu.set_text(self._ctx_menu_button_text())
        self._append_log(msg)
        if not ok:
            messagebox.showerror("右键菜单设置失败", msg)
        else:
            messagebox.showinfo("右键菜单设置", msg)

    # ------------------------------------------------------------------
    # 日志抽屉 & 报告导出 & 线程任务调度
    # ------------------------------------------------------------------
    def _toggle_log_drawer(self) -> None:
        self._log_visible = not self._log_visible
        if self._log_visible:
            self.log_drawer.pack(fill="x")
            self.btn_log_toggle.set_text("收起日志 ▴")
        else:
            self.log_drawer.pack_forget()
            self.btn_log_toggle.set_text("详情日志 ▾")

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

    def _record_report(
        self,
        category: str,
        target: str,
        method: str,
        success: bool,
        bytes_processed: int = 0,
        files_processed: int = 0,
        verified: bool = False,
        summary: str = "",
        details: list[str] | None = None,
    ) -> None:
        with self._report_lock:
            self._report.add_entry(
                category=category,
                target=target,
                method=method,
                success=success,
                bytes_processed=bytes_processed,
                files_processed=files_processed,
                verified=verified,
                summary=summary,
                details=details or [],
            )

    def _export_report_dialog(self) -> None:
        out_file = filedialog.asksaveasfilename(
            title="导出防篡改数据擦除审计证书",
            defaultextension=".html",
            initialfile="CleanSlate_擦除审计证书.html",
            filetypes=[
                ("HTML 可打印审计证书 (*.html)", "*.html"),
                ("Markdown 报告 (*.md)", "*.md"),
                ("JSON 校验数据 (*.json)", "*.json"),
            ],
        )
        if not out_file:
            return
        ext = Path(out_file).suffix.lower()
        with self._report_lock:
            if ext == ".json":
                saved = self._report.export_json(out_file, self._drives)
            elif ext == ".md":
                saved = self._report.export_markdown(out_file, self._drives)
            else:
                saved = self._report.export_html(out_file, self._drives)
        self._append_log(f"已导出防篡改擦除审计证书: {saved}")
        messagebox.showinfo("导出成功", f"已生成带 SHA-256 防篡改指纹的审计证书：\n{saved}")

    def _set_busy(self, busy: bool) -> None:
        self._is_busy = busy
        state = "disabled" if busy else "normal"
        self.btn_run_one_stop.configure_state(state)
        self.btn_run_free_wipe.configure_state(state)
        self.btn_run_shred.configure_state(state)
        self.btn_sys_harden.configure_state(state)
        self.btn_cancel.configure_state("normal" if busy else "disabled")

    def _run_background(self, task_name: str, worker: Callable[[], None]) -> None:
        if self._is_busy:
            messagebox.showinfo("任务进行中", "当前已有擦除任务正在执行，请等待完成或先取消。")
            return
        self._cancel_event.clear()
        self._set_busy(True)
        self.progressbar.set(0.0)
        self.lbl_phase.configure(text=f"正在执行：{task_name}")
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
            self.btn_cancel.configure_state("disabled")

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
                    self.progressbar.set(payload.percent)
                    self.lbl_phase.configure(text=payload.phase)
                    if payload.speed_bps > 0:
                        speed_mb = payload.speed_bps / (1024 * 1024)
                        eta_s = int(payload.eta_seconds)
                        m, s = divmod(eta_s, 60)
                        self.lbl_metrics.configure(
                            text=f"{payload.percent:.1f}% · {speed_mb:.1f} MB/s · 剩余 {m:02d}:{s:02d}"
                        )
                    else:
                        self.lbl_metrics.configure(text=f"{payload.percent:.1f}%")
                elif kind == "log":
                    self._append_log(str(payload))
                elif kind == "done":
                    self._set_busy(False)
                    self.progressbar.set(100.0)
                    self.lbl_phase.configure(text=f"已完成：{payload}")
                    self._append_log(f"=== 任务完成：{payload} ===")
                    self._refresh_privacy_scan()
                    self._refresh_drives()
                    self._refresh_audit()
                elif kind == "cancelled":
                    self._set_busy(False)
                    self.progressbar.set(0.0)
                    self.lbl_phase.configure(text=f"已取消：{payload}")
                    self._append_log(f"=== 已取消并释放临时空间：{payload} ===")
                    self._refresh_drives()
                elif kind == "error":
                    self._set_busy(False)
                    self.lbl_phase.configure(text="执行异常")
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
        do_mru: bool = True,
    ) -> None:
        hardening_logs: list[str] = []
        all_ok = True
        for enabled, fn in (
            (do_recycle, empty_recycle_bin),
            (do_vss, delete_shadow_copies),
            (do_hiber, disable_hibernation),
            (do_pagefile, enable_clear_pagefile_at_shutdown),
            (do_mru, clean_explorer_mru_traces),
            (do_clip_dns, flush_dns_and_clipboard),
        ):
            if enabled:
                ok, msg = fn()
                all_ok = all_ok and ok
                hardening_logs.append(msg)
                self._emit_log(msg)
        if do_usn:
            for dl in drive_letters:
                ok, msg = purge_usn_journal(dl)
                all_ok = all_ok and ok
                hardening_logs.append(msg)
                self._emit_log(msg)
        if hardening_logs:
            self._record_report(
                category="系统级防恢复加固",
                target=", ".join(f"{dl}:" for dl in drive_letters) or "本机系统",
                method="VSS / USN / MRU / Pagefile / Hibernation",
                success=all_ok,
                summary=f"执行 {len(hardening_logs)} 项系统级防恢复清理",
                details=hardening_logs,
            )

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
                f"以下软件正在运行：{', '.join(running)}\n"
                "建议先关闭后再清理，否则部分占用中的文件可能跳过。\n\n是否仍继续执行？",
            )
            if not proceed:
                return

        total_files = sum(it.file_count for it in selected_items)
        total_bytes = sum(it.size_bytes for it in selected_items)
        has_backup_warn = any(it.requires_backup_warning for it in selected_items)
        warn_extra = (
            "\n\n⚠ 注意：您勾选了密钥、聊天记录或个人文件夹，请确保已迁移至新电脑！"
            if has_backup_warn
            else ""
        )

        if not messagebox.askyesno(
            "不可逆粉碎确认",
            f"即将永久粉碎 {len(selected_items)} 项隐私数据（{total_files} 个文件，{format_bytes(total_bytes)}）"
            f"并执行所选系统加固。{warn_extra}\n\n数据粉碎后无法恢复，是否继续？",
        ):
            return

        method = WipeMethod(self.one_stop_method_var.get())
        do_recycle = self.var_sys_recycle.get()
        do_vss = self.var_sys_vss.get()
        do_usn = self.var_sys_usn.get()
        do_hiber = self.var_sys_hiber.get()
        do_pagefile = self.var_sys_pagefile.get()
        do_mru = self.var_sys_mru.get()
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
                self._record_report(
                    category="隐私痕迹粉碎",
                    target=f"{len(selected_items)} 类隐私目录",
                    method=method.value,
                    success=res.success,
                    bytes_processed=res.bytes_processed,
                    files_processed=res.files_processed,
                    verified=res.verified,
                    summary=res.summary,
                    details=[it.name for it in selected_items],
                )

            self._run_selected_system_hardening(
                do_recycle,
                do_vss,
                do_usn,
                do_hiber,
                do_pagefile,
                do_clip_dns,
                fixed_letters,
                do_mru=do_mru,
            )

        self._run_background("一站式隐私粉碎与系统加固", _worker)

    def _start_free_space_wipe(self) -> None:
        selected_drives = [
            d for d in self._drives if self._drive_vars.get(d.letter) and self._drive_vars[d.letter].get()
        ]
        if not selected_drives:
            messagebox.showinfo("未选择分区", "请至少勾选一个需要擦除空闲空间的磁盘分区。")
            return

        method = WipeMethod(self.free_method_var.get())
        ssd_warn = is_multipass_ssd_warning(any(d.is_ssd for d in selected_drives), method)
        if ssd_warn:
            if not messagebox.askyesno("SSD 闪存提示", f"{ssd_warn}\n\n是否仍继续使用多轮覆写？"):
                return

        total_free = sum(d.free_bytes for d in selected_drives)
        names = ", ".join(f"{d.letter}:" for d in selected_drives)
        if not messagebox.askyesno(
            "确认开始深度防恢复擦除",
            f"即将覆写分区 [{names}] 的空闲空间（约 {format_bytes(total_free)}）。\n\n"
            "• 现有系统与文件不会被删除\n"
            "• 完成后磁盘可用空间将完整自动归还\n"
            "• SSD 分区会自动执行 TRIM 物理擦除\n\n是否开始？",
        ):
            return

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
                self._record_report(
                    category="空闲空间防恢复擦除",
                    target=f"{d.letter}: ({d.media_type}/{d.bus_type})",
                    method=method.value,
                    success=res.success,
                    bytes_processed=res.bytes_processed,
                    verified=res.verified,
                    summary=res.summary,
                    details=res.details,
                )

        self._run_background(f"空闲空间深擦 ({names})", _worker)

    def _start_custom_shred(self) -> None:
        if not self._shred_targets:
            messagebox.showinfo("列表为空", "请先添加需要彻底粉碎的文件或文件夹。")
            return
        targets = list(self._shred_targets)
        if not messagebox.askyesno(
            "永久粉碎确认",
            f"确定要彻底粉碎列表中的 {len(targets)} 个项目吗？\n\n"
            "完成后无法通过回收站或数据恢复软件找回。",
        ):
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
            self._record_report(
                category="自定义文件粉碎",
                target=f"{len(targets)} 个用户指定项目",
                method=method.value,
                success=res.success,
                bytes_processed=res.bytes_processed,
                files_processed=res.files_processed,
                verified=res.verified,
                summary=res.summary,
            )

        self._clear_shred_list()
        self._run_background("自定义文件强力粉碎", _worker)

    def _start_system_hardening_only(self) -> None:
        fixed_letters = [d.letter for d in self._drives if d.drive_type == "Fixed"]

        def _worker() -> None:
            self._run_selected_system_hardening(
                True, True, True, True, True, True, fixed_letters, do_mru=True
            )

        self._run_background("系统级防恢复加固", _worker)

    def _on_close(self) -> None:
        if self._is_busy:
            if not messagebox.askyesno(
                "任务运行中", "当前仍有擦除任务正在执行，退出将中止并清理临时文件。确认退出？"
            ):
                return
            self._cancel_event.set()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def launch_gui(initial_shred_paths: list[Path] | None = None) -> None:
    app = CleanSlateApp(initial_shred_paths=initial_shred_paths)
    app.run()
