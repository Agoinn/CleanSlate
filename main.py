"""CleanSlate 净盘护卫 —— 入口文件（支持桌面 GUI 与 CLI 自动化模式）。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cleanslate import __app_name__, __version__
from cleanslate.disk_info import format_bytes, list_drives
from cleanslate.system_reset import run_presale_audit
from cleanslate.wipe_engine import WipeMethod, shred_paths, wipe_free_space


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="CleanSlate",
        description=f"{__app_name__} v{__version__} - Windows 换机防数据恢复安全擦除工具",
    )
    parser.add_argument("--audit", action="store_true", help="输出整机磁盘与防恢复体检报告")
    parser.add_argument(
        "--wipe-free",
        metavar="DRIVE",
        help="擦除指定盘符或目录的空闲空间（如 D:\\）",
    )
    parser.add_argument(
        "--shred",
        nargs="+",
        metavar="PATH",
        help="强力粉碎指定文件或目录",
    )
    parser.add_argument(
        "--method",
        choices=[m.value for m in WipeMethod],
        default=WipeMethod.ZERO.value,
        help="覆写算法：zero (单轮清零) | random (单轮随机) | dod3 (三轮)",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="跳过交互式确认（执行破坏性 CLI 命令时必须显式提供）",
    )
    return parser.parse_args(argv)


def _run_audit_cli() -> int:
    print(f"=== {__app_name__} v{__version__} 换机体检报告 ===\n")
    print("[磁盘分区检测]")
    for d in list_drives(include_removable=True):
        print(
            f"  {d.letter}: ({d.label}) | {d.summary_tag} | "
            f"可用 {format_bytes(d.free_bytes)} / 总计 {format_bytes(d.total_bytes)} | BitLocker: {d.bitlocker_status}"
        )
    print("\n[防恢复安全审计]")
    for item in run_presale_audit():
        print(f"  [{item.status}] {item.title}: {item.detail}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv if argv is not None else sys.argv[1:])

    if args.audit:
        return _run_audit_cli()

    if args.wipe_free:
        if not args.yes:
            print("安全拦截：CLI 空闲空间擦除必须附加 --yes 参数确认。")
            return 2
        target = Path(args.wipe_free)
        drives = {d.letter: d for d in list_drives(include_removable=True)}
        letter = str(target).rstrip(":\\").upper()
        drv = drives.get(letter)
        res = wipe_free_space(
            target,
            method=WipeMethod(args.method),
            is_system_drive=drv.is_system if drv else False,
            is_ssd=drv.is_ssd if drv else False,
        )
        print(res.summary)
        for det in res.details:
            print(" -", det)
        for err in res.errors:
            print(" [WARN]", err)
        return 0 if res.success else 1

    if args.shred:
        if not args.yes:
            print("安全拦截：CLI 永久粉碎必须附加 --yes 参数确认。")
            return 2
        res = shred_paths(args.shred, method=WipeMethod(args.method))
        print(res.summary)
        for err in res.errors:
            print(" [WARN]", err)
        return 0 if res.success else 1

    from cleanslate.ui.app import launch_gui

    launch_gui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
