"""CleanSlate 净盘护卫 —— 入口文件（支持桌面 GUI 与 CLI 自动化模式）。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cleanslate import __app_name__, __version__
from cleanslate.audit_report import ErasureReport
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
        help="强力粉碎指定文件或目录（CLI 模式）",
    )
    parser.add_argument(
        "--shred-gui",
        nargs="+",
        metavar="PATH",
        help="打开桌面界面并预加载指定文件或目录到强力粉碎机（用于右键菜单集成）",
    )
    parser.add_argument(
        "--method",
        choices=[m.value for m in WipeMethod],
        default=WipeMethod.ZERO.value,
        help="覆写算法：zero | random | dod3 | schneier7",
    )
    parser.add_argument(
        "--report",
        metavar="FILE",
        help="将审计体检或 CLI 擦除结果导出为防篡改证书（支持 .html / .md / .json）",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="跳过交互式确认（执行破坏性 CLI 命令时必须显式提供）",
    )
    return parser.parse_args(argv)


def _export_cli_report(report: ErasureReport, out_path: str, drives) -> None:
    ext = Path(out_path).suffix.lower()
    if ext == ".json":
        saved = report.export_json(out_path, drives)
    elif ext == ".md":
        saved = report.export_markdown(out_path, drives)
    else:
        saved = report.export_html(out_path, drives)
    print(f"已导出防篡改审计证书: {saved}")


def _run_audit_cli(report_path: str | None = None) -> int:
    drives = list_drives(include_removable=True)
    print(f"=== {__app_name__} v{__version__} 换机体检报告 ===\n")
    print("[磁盘分区检测]")
    for d in drives:
        hw = f"{d.disk_model}" + (f" SN:{d.serial_number}" if d.serial_number != "Unknown" else "")
        print(
            f"  {d.letter}: ({d.label}) | {d.summary_tag} | {hw} | "
            f"可用 {format_bytes(d.free_bytes)} / 总计 {format_bytes(d.total_bytes)} | BitLocker: {d.bitlocker_status}"
        )
    print("\n[防恢复安全审计]")
    audit_items = run_presale_audit()
    for item in audit_items:
        print(f"  [{item.status}] {item.title}: {item.detail}")
    if report_path:
        rep = ErasureReport()
        rep.add_entry(
            category="整机换机体检",
            target="本机全部固定分区",
            method="只读安全审计",
            success=all(it.status == "OK" for it in audit_items),
            summary="CLI 换机防恢复体检快照",
            details=[f"[{it.status}] {it.title}: {it.detail}" for it in audit_items],
        )
        _export_cli_report(rep, report_path, drives)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv if argv is not None else sys.argv[1:])

    if args.audit:
        return _run_audit_cli(args.report)

    if args.wipe_free:
        if not args.yes:
            print("安全拦截：CLI 空闲空间擦除必须附加 --yes 参数确认。")
            return 2
        target = Path(args.wipe_free)
        drives_list = list_drives(include_removable=True)
        drives = {d.letter: d for d in drives_list}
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
        if args.report:
            rep = ErasureReport()
            rep.add_entry(
                category="空闲空间防恢复擦除",
                target=str(target),
                method=args.method,
                success=res.success,
                bytes_processed=res.bytes_processed,
                verified=res.verified,
                summary=res.summary,
                details=res.details,
            )
            _export_cli_report(rep, args.report, drives_list)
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

    shred_gui_paths = [Path(p) for p in args.shred_gui] if args.shred_gui else None
    launch_gui(initial_shred_paths=shred_gui_paths)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
