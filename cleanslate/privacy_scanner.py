"""隐私痕迹与敏感残留扫描器（只读扫描，绝不自动删除）。

扫描范围分为四大类：
1. 系统日常痕迹（临时文件、缩略图缓存、最近打开记录、崩溃转储）
2. 浏览器隐私数据（历史记录、Cookie、自动填充、已保存密码库）
3. 开发者凭据与密钥（SSH 私钥、Git 凭据、云服务 Token）
4. 聊天软件与个人资料目录（微信/QQ/钉钉/飞书本地数据、桌面/文档/下载 —— 默认不勾选，需用户显式确认）
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .safety import is_protected_path


@dataclass(slots=True)
class PrivacyItem:
    """单个可扫描并安全粉碎的隐私项目。"""

    item_id: str
    category: str
    name: str
    description: str
    paths: list[Path] = field(default_factory=list)
    size_bytes: int = 0
    file_count: int = 0
    risk_level: str = "中"  # 高 / 中 / 低
    default_selected: bool = True
    requires_backup_warning: bool = False

    @property
    def exists(self) -> bool:
        return len(self.paths) > 0


def _measure_paths(paths: Iterable[Path]) -> tuple[list[Path], int, int]:
    """统计实际存在且非受保护路径的大小与文件数量。"""
    existing: list[Path] = []
    total_size = 0
    total_files = 0

    for p in paths:
        if not p.exists() or is_protected_path(p):
            continue
        existing.append(p)
        if p.is_file():
            total_files += 1
            try:
                total_size += p.stat().st_size
            except OSError:
                pass
        elif p.is_dir():
            for root, _, filenames in os.walk(p, followlinks=False):
                rp = Path(root)
                for fn in filenames:
                    fp = rp / fn
                    total_files += 1
                    if not fp.is_symlink():
                        try:
                            total_size += fp.stat().st_size
                        except OSError:
                            pass
    return existing, total_size, total_files


def _expand(raw: str) -> Path:
    return Path(os.path.expandvars(raw))


def _glob_existing(base: Path, pattern: str) -> list[Path]:
    if not base.exists() or not base.is_dir():
        return []
    return list(base.glob(pattern))


def scan_privacy_items(home_dir: Path | None = None) -> list[PrivacyItem]:
    """扫描当前用户的隐私痕迹与敏感目录，返回存在项列表。"""
    home = home_dir or Path.home()
    local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
    roaming_app = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
    temp_dir = Path(os.environ.get("TEMP", str(local_app / "Temp")))

    # 待检测项定义表：(id, category, name, desc, candidate_paths, risk, default_sel, backup_warn)
    candidates: list[
        tuple[str, str, str, str, list[Path], str, bool, bool]
    ] = [
        (
            "win_temp",
            "系统日常痕迹",
            "用户临时文件 (Temp)",
            "各类安装包、编辑器与系统运行留下的临时缓存文件",
            [temp_dir],
            "低",
            True,
            False,
        ),
        (
            "win_recent",
            "系统日常痕迹",
            "最近访问记录与跳转列表 (Recent)",
            "暴露最近打开过的文档名称、路径与使用习惯",
            [roaming_app / "Microsoft" / "Windows" / "Recent"],
            "中",
            True,
            False,
        ),
        (
            "win_thumbcache",
            "系统日常痕迹",
            "资源管理器缩略图缓存",
            "即使照片已删除，缩略图缓存中仍可能保留图片预览",
            _glob_existing(
                local_app / "Microsoft" / "Windows" / "Explorer", "thumbcache_*.db"
            )
            + _glob_existing(
                local_app / "Microsoft" / "Windows" / "Explorer", "iconcache_*.db"
            ),
            "高",
            True,
            False,
        ),
        (
            "win_crashdumps",
            "系统日常痕迹",
            "应用崩溃转储 (CrashDumps)",
            "程序崩溃时转储的内存快照，可能包含明文敏感信息",
            [local_app / "CrashDumps"],
            "中",
            True,
            False,
        ),
        (
            "browser_chrome",
            "浏览器隐私数据",
            "Google Chrome 浏览器配置与密码库",
            "包含浏览历史、Cookie、登录态、书签及本地保存密码（请先关闭 Chrome）",
            [local_app / "Google" / "Chrome" / "User Data"],
            "高",
            True,
            False,
        ),
        (
            "browser_edge",
            "浏览器隐私数据",
            "Microsoft Edge 浏览器配置与密码库",
            "包含浏览历史、Cookie、登录态及本地缓存（请先关闭 Edge）",
            [local_app / "Microsoft" / "Edge" / "User Data"],
            "高",
            True,
            False,
        ),
        (
            "browser_firefox",
            "浏览器隐私数据",
            "Mozilla Firefox 浏览器配置",
            "包含历史记录、Cookie 与本地密码数据库（请先关闭 Firefox）",
            [roaming_app / "Mozilla" / "Firefox" / "Profiles"],
            "高",
            True,
            False,
        ),
        (
            "browser_brave",
            "浏览器隐私数据",
            "Brave 浏览器配置",
            "包含浏览历史、钱包缓存与登录态",
            [local_app / "BraveSoftware" / "Brave-Browser" / "User Data"],
            "高",
            True,
            False,
        ),
        (
            "cred_ssh",
            "开发者密钥与凭据",
            "SSH 私钥与配置 (~/.ssh)",
            "包含服务器登录私钥、known_hosts 等极高风险凭据",
            [home / ".ssh"],
            "高",
            True,
            True,
        ),
        (
            "cred_dev_tokens",
            "开发者密钥与凭据",
            "Git / 云服务 / 包管理器凭据",
            "包含 .git-credentials、.aws、.kube、.docker、.npmrc、.pypirc",
            [
                home / ".git-credentials",
                home / ".gitconfig",
                home / ".aws",
                home / ".kube",
                home / ".docker",
                home / ".npmrc",
                home / ".pypirc",
                home / ".netrc",
            ],
            "高",
            True,
            True,
        ),
        (
            "im_wechat",
            "聊天与办公数据（慎选）",
            "微信 PC 端本地聊天与文件目录",
            "包含微信接收的文件、图片缓存及加密聊天库（请务必确认已完成换机迁移后再勾选！）",
            [
                home / "Documents" / "WeChat Files",
                home / "Documents" / "xwechat_files",
                roaming_app / "Tencent" / "WeChat",
                roaming_app / "Tencent" / "xwechat",
            ],
            "高",
            False,
            True,
        ),
        (
            "im_qq",
            "聊天与办公数据（慎选）",
            "QQ / TIM 本地聊天与文件目录",
            "包含 QQ 接收文件与本地消息缓存（请确认已迁移后勾选）",
            [
                home / "Documents" / "Tencent Files",
                roaming_app / "Tencent" / "QQ",
            ],
            "高",
            False,
            True,
        ),
        (
            "im_work",
            "聊天与办公数据（慎选）",
            "钉钉 / 飞书 / 企业微信本地缓存",
            "包含办公聊天记录缓存与下载文件（请确认无需保留后勾选）",
            [
                roaming_app / "DingTalk",
                local_app / "LarkShell",
                roaming_app / "Feishu",
                home / "Documents" / "WXWork",
            ],
            "高",
            False,
            True,
        ),
        (
            "user_desktop_docs",
            "个人文件目录（慎选）",
            "桌面 / 文档 / 下载 / 图片 / 视频",
            "用户个人核心文件目录（仅在您已将所有资料转移到新电脑后勾选粉碎）",
            [
                home / "Desktop",
                home / "Documents",
                home / "Downloads",
                home / "Pictures",
                home / "Videos",
            ],
            "高",
            False,
            True,
        ),
    ]

    found_items: list[PrivacyItem] = []
    for (
        item_id,
        category,
        name,
        desc,
        cand_paths,
        risk,
        default_sel,
        backup_warn,
    ) in candidates:
        existing, size_b, file_cnt = _measure_paths(cand_paths)
        if not existing:
            continue
        found_items.append(
            PrivacyItem(
                item_id=item_id,
                category=category,
                name=name,
                description=desc,
                paths=existing,
                size_bytes=size_b,
                file_count=file_cnt,
                risk_level=risk,
                default_selected=default_sel,
                requires_backup_warning=backup_warn,
            )
        )

    return found_items


def detect_running_browsers() -> list[str]:
    """检测正在运行的常见浏览器进程，提醒用户先关闭再粉碎其配置库。"""
    if os.name != "nt":
        return []
    import subprocess

    targets = {
        "chrome.exe": "Google Chrome",
        "msedge.exe": "Microsoft Edge",
        "firefox.exe": "Mozilla Firefox",
        "brave.exe": "Brave",
        "wechat.exe": "微信",
        "weixin.exe": "微信",
        "qq.exe": "QQ",
    }
    found: list[str] = []
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=creationflags,
        )
        out_lower = proc.stdout.lower()
        for exe, label in targets.items():
            if f'"{exe}"' in out_lower and label not in found:
                found.append(label)
    except Exception:
        pass
    return found
