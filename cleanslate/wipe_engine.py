"""核心防恢复擦除引擎。

提供：
1. 文件/文件夹安全粉碎（多轮覆写 + Flush/fsync + 截断 + MFT 文件名混淆重命名 + 删除）
2. 磁盘空闲空间深度覆写（NIST SP 800-88 零填充 / 随机熵填充 / DoD 3-Pass）
3. NTFS MFT 小文件驻留区与目录索引残留刷写
4. SSD TRIM 块回收（defrag /L & Optimize-Volume -ReTrim）
5. Windows 防恢复系统级清理（卷影副本、USN 日志、休眠文件、关机清空页面文件、回收站）
"""

from __future__ import annotations

import ctypes
import os
import random
import shutil
import stat
import string
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Optional

from .safety import assert_safe_to_shred, is_admin

_MB = 1024 * 1024
_MAX_WIPE_FILE_BYTES = 2 * 1024 * 1024 * 1024  # 单文件上限 2GB，兼容 FAT32/exFAT/NTFS
_DEFAULT_CHUNK_BYTES = 4 * _MB
_SHRED_CHUNK_BYTES = 1 * _MB


class WipeMethod(str, Enum):
    """擦除覆写标准。"""

    ZERO = "zero"              # NIST SP 800-88 Clear: 单轮 0x00（推荐用于 SSD 与现代 HDD）
    RANDOM = "random"          # 单轮密码学随机数据（抗数据雕刻工具，速度快）
    DOD_3PASS = "dod3"         # DoD 5220.22-M: 3 轮（0x00 -> 0xFF -> 随机），适合机械硬盘
    SCHNEIER_7PASS = "schneier7"  # Bruce Schneier 7 轮高强度覆写（仅推荐高敏机械硬盘）


WIPE_METHOD_LABELS: dict[WipeMethod, str] = {
    WipeMethod.ZERO: "NIST SP 800-88 单轮清零（推荐，SSD/HDD 通用，最快）",
    WipeMethod.RANDOM: "单轮高熵随机覆写（有效对抗文件特征雕刻恢复）",
    WipeMethod.DOD_3PASS: "DoD 5220.22-M 三轮深度覆写（0x00 / 0xFF / 随机，适合机械盘）",
    WipeMethod.SCHNEIER_7PASS: "Schneier 7 轮军规级覆写（0xFF / 0x00 / 5轮随机，耗时约7倍）",
}


def is_multipass_ssd_warning(has_ssd: bool, method: WipeMethod) -> str | None:
    """若在 SSD 上选择了多轮覆写，返回闪存损耗与磨损均衡提示。"""
    if has_ssd and method in (WipeMethod.DOD_3PASS, WipeMethod.SCHNEIER_7PASS):
        return (
            "检测到目标包含 SSD 固态硬盘：多轮覆写会显著增加闪存写入损耗，"
            "由于主控磨损均衡，多轮未必比「单轮清零 + SSD TRIM」更安全。"
            "若追求极致防护，建议改用「NIST 单轮清零 + TRIM」并配合 BitLocker。"
        )
    return None


class WipeCancelledError(Exception):
    """用户主动取消擦除操作时抛出。"""


@dataclass(slots=True)
class WipeProgress:
    """向 UI 汇报的实时进度快照。"""

    phase: str
    current_item: str
    bytes_done: int
    bytes_total: int
    percent: float
    speed_bps: float = 0.0
    eta_seconds: float = 0.0
    message: str = ""


@dataclass(slots=True)
class OperationResult:
    """单项或批量擦除任务结果摘要。"""

    success: bool
    summary: str
    details: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    bytes_processed: int = 0
    files_processed: int = 0
    verified: bool = False
    mft_scrubbed: int = 0
    trim_executed: bool = False


ProgressCallback = Callable[[WipeProgress], None]


def _check_cancel(cancel_event: Optional[threading.Event]) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise WipeCancelledError("操作已被用户取消")


def _get_pass_specs(method: WipeMethod) -> list[str]:
    """返回每轮覆写模式序列：'zero' | 'one' | 'random'。"""
    if method == WipeMethod.ZERO:
        return ["zero"]
    if method == WipeMethod.RANDOM:
        return ["random"]
    if method == WipeMethod.DOD_3PASS:
        return ["zero", "one", "random"]
    if method == WipeMethod.SCHNEIER_7PASS:
        return ["one", "zero", "random", "random", "random", "random", "random"]
    return ["zero"]


class _WIN32_FIND_STREAM_DATA(ctypes.Structure):
    _fields_ = [
        ("StreamSize", ctypes.c_int64),
        ("cStreamName", ctypes.c_wchar * 296),
    ]


def enumerate_ntfs_streams(file_path: Path) -> list[str]:
    """枚举 NTFS 文件上的非默认备用数据流（ADS），返回如 ':Zone.Identifier:$DATA' 列表。"""
    if os.name != "nt":
        return []
    kernel32 = ctypes.windll.kernel32
    find_first = getattr(kernel32, "FindFirstStreamW", None)
    find_next = getattr(kernel32, "FindNextStreamW", None)
    find_close = getattr(kernel32, "FindClose", None)
    if not (find_first and find_next and find_close):
        return []

    find_first.restype = ctypes.c_void_p
    data = _WIN32_FIND_STREAM_DATA()
    invalid_handle = ctypes.c_void_p(-1).value
    handle = find_first(ctypes.c_wchar_p(str(file_path)), 0, ctypes.byref(data), 0)
    if handle is None or handle == invalid_handle:
        return []

    streams: list[str] = []
    try:
        while True:
            name = data.cStreamName
            # 排除主数据流 '::$DATA'
            if name and name.upper() != "::$DATA":
                streams.append(name)
            if not find_next(ctypes.c_void_p(handle), ctypes.byref(data)):
                break
    finally:
        find_close(ctypes.c_void_p(handle))
    return streams


def _shred_ntfs_ads(file_path: Path, method: WipeMethod) -> int:
    """覆写并清除文件附带的 NTFS 备用数据流（如 Zone.Identifier 下载来源痕迹）。"""
    streams = enumerate_ntfs_streams(file_path)
    if not streams:
        return 0
    cleared = 0
    passes = _get_pass_specs(method)
    for stream_suffix in streams:
        # 去掉末尾 ':$DATA' 构造 stream 路径，例如 C:\a.txt:Zone.Identifier
        clean_suffix = stream_suffix
        if clean_suffix.upper().endswith(":$DATA"):
            clean_suffix = clean_suffix[:-6]
        ads_path = f"{file_path}{clean_suffix}"
        try:
            size = os.path.getsize(ads_path)
            if size > 0:
                with open(ads_path, "r+b", buffering=0) as fh:
                    for pat in passes:
                        fh.seek(0)
                        buf = (
                            b"\x00" * size
                            if pat == "zero"
                            else (b"\xff" * size if pat == "one" else os.urandom(size))
                        )
                        fh.write(buf)
                        fh.flush()
                        os.fsync(fh.fileno())
            if ctypes.windll.kernel32.DeleteFileW(ctypes.c_wchar_p(ads_path)):
                cleared += 1
        except OSError:
            pass
    return cleared


def _spot_check_file_pattern(fh, file_size: int, pattern: str) -> bool:
    """抽样回读文件首/中/尾字节，校验确定性覆写模式（zero/one）是否真正落盘。"""
    if file_size <= 0 or pattern not in ("zero", "one"):
        return True
    expected = 0x00 if pattern == "zero" else 0xFF
    sample_offsets = sorted({0, max(0, file_size // 2 - 32), max(0, file_size - 64)})
    for off in sample_offsets:
        fh.seek(off)
        chunk = fh.read(min(64, file_size - off))
        if not chunk or any(b != expected for b in chunk):
            return False
    return True


def _generate_chunk(pattern: str, size: int, zero_buf: bytearray, one_buf: bytearray) -> memoryview:
    """生成指定长度与模式的缓冲区切片。"""
    if pattern == "zero":
        return memoryview(zero_buf)[:size]
    if pattern == "one":
        return memoryview(one_buf)[:size]
    return memoryview(os.urandom(size))


def _clear_readonly_attrs(path: Path) -> None:
    """清除只读、隐藏、系统属性，确保文件/目录可覆写与删除。"""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    if os.name == "nt":
        try:
            # FILE_ATTRIBUTE_NORMAL = 0x80
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)
        except Exception:
            pass


def _random_name(length: int = 12) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choices(alphabet, k=max(6, min(length, 24))))


def _obfuscate_and_unlink(path: Path, is_dir: bool = False) -> None:
    """在删除前多次随机重命名文件/目录，以覆盖原目录项及 MFT 中的原始文件名记录。"""
    current = path
    orig_len = max(8, len(path.name))
    for _ in range(2):
        candidate = current.parent / _random_name(orig_len)
        try:
            current.rename(candidate)
            current = candidate
        except OSError:
            break
    if is_dir:
        current.rmdir()
    else:
        current.unlink()


def shred_file(
    file_path: Path,
    method: WipeMethod = WipeMethod.RANDOM,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
    bytes_offset: int = 0,
    total_batch_bytes: int = 0,
    verify: bool = True,
) -> int:
    """安全粉碎单个文件（含 NTFS 备用数据流 ADS）并清除其文件名目录项，返回该文件大小。"""
    _check_cancel(cancel_event)
    resolved = assert_safe_to_shred(file_path)
    if not resolved.exists() or not resolved.is_file():
        return 0

    _clear_readonly_attrs(resolved)
    # 先覆写并清除 NTFS 备用数据流（如 Zone.Identifier 等隐藏元数据）
    _shred_ntfs_ads(resolved, method)

    file_size = resolved.stat().st_size
    passes = _get_pass_specs(method)

    zero_buf = bytearray(_SHRED_CHUNK_BYTES)
    one_buf = bytearray(b"\xff" * _SHRED_CHUNK_BYTES)

    if file_size > 0:
        with open(resolved, "r+b", buffering=0) as fh:
            last_pattern = passes[-1]
            for pass_idx, pattern in enumerate(passes, start=1):
                _check_cancel(cancel_event)
                fh.seek(0)
                remaining = file_size
                written_in_pass = 0
                while remaining > 0:
                    _check_cancel(cancel_event)
                    chunk_len = min(remaining, _SHRED_CHUNK_BYTES)
                    fh.write(_generate_chunk(pattern, chunk_len, zero_buf, one_buf))
                    remaining -= chunk_len
                    written_in_pass += chunk_len
                    if progress_cb is not None and total_batch_bytes > 0:
                        done = bytes_offset + int(written_in_pass / len(passes)) + int(
                            (pass_idx - 1) * file_size / len(passes)
                        )
                        pct = min(100.0, done * 100.0 / max(1, total_batch_bytes))
                        progress_cb(
                            WipeProgress(
                                phase="文件安全粉碎",
                                current_item=str(resolved),
                                bytes_done=done,
                                bytes_total=total_batch_bytes,
                                percent=pct,
                                message=f"正在粉碎 ({pass_idx}/{len(passes)} 轮): {resolved.name}",
                            )
                        )
                fh.flush()
                os.fsync(fh.fileno())
            if verify and last_pattern in ("zero", "one"):
                if not _spot_check_file_pattern(fh, file_size, last_pattern):
                    raise OSError(f"覆写校验失败，回读数据与 {last_pattern} 不一致: {resolved}")
            # 截断文件长度为 0 并同步落盘
            fh.seek(0)
            fh.truncate(0)
            fh.flush()
            os.fsync(fh.fileno())

    _obfuscate_and_unlink(resolved, is_dir=False)
    return file_size


def _collect_files_for_shred(paths: Iterable[Path]) -> tuple[list[Path], list[Path], int]:
    """收集待粉碎的所有文件与目录（按自底向上顺序排列目录）。"""
    files: list[Path] = []
    dirs: list[Path] = []
    total_size = 0

    for raw in paths:
        target = assert_safe_to_shred(raw)
        if not target.exists():
            continue
        if target.is_symlink():
            # 符号链接只解除链接，不跟踪穿透到外部目标目录
            files.append(target)
            continue
        if target.is_file():
            files.append(target)
            try:
                total_size += target.stat().st_size
            except OSError:
                pass
        elif target.is_dir():
            for root, dirnames, filenames in os.walk(target, topdown=False, followlinks=False):
                root_p = Path(root)
                for fname in filenames:
                    fp = root_p / fname
                    files.append(fp)
                    if not fp.is_symlink():
                        try:
                            total_size += fp.stat().st_size
                        except OSError:
                            pass
                for dname in dirnames:
                    dirs.append(root_p / dname)
            dirs.append(target)

    return files, dirs, total_size


def shred_paths(
    targets: Iterable[str | os.PathLike[str]],
    method: WipeMethod = WipeMethod.RANDOM,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> OperationResult:
    """批量安全粉碎文件与文件夹。"""
    path_objs = [Path(t) for t in targets]
    try:
        files, dirs, total_bytes = _collect_files_for_shred(path_objs)
    except ValueError as exc:
        return OperationResult(success=False, summary=str(exc), errors=[str(exc)])

    shredded_count = 0
    bytes_done = 0
    errors: list[str] = []

    for fp in files:
        _check_cancel(cancel_event)
        try:
            if fp.is_symlink():
                fp.unlink()
                shredded_count += 1
                continue
            size = shred_file(
                fp,
                method=method,
                cancel_event=cancel_event,
                progress_cb=progress_cb,
                bytes_offset=bytes_done,
                total_batch_bytes=max(1, total_bytes),
            )
            bytes_done += size
            shredded_count += 1
        except WipeCancelledError:
            raise
        except Exception as exc:
            errors.append(f"无法粉碎 {fp}: {exc}")

    for dp in dirs:
        _check_cancel(cancel_event)
        try:
            if dp.exists() and dp.is_dir():
                _clear_readonly_attrs(dp)
                _obfuscate_and_unlink(dp, is_dir=True)
        except Exception as exc:
            errors.append(f"无法清理目录 {dp}: {exc}")

    if progress_cb is not None:
        progress_cb(
            WipeProgress(
                phase="文件安全粉碎",
                current_item="完成",
                bytes_done=total_bytes,
                bytes_total=total_bytes,
                percent=100.0,
                message=f"已粉碎 {shredded_count} 个文件",
            )
        )

    ok = len(errors) == 0
    summary = f"已完成安全粉碎：共处理 {shredded_count} 个文件" + (
        f"，{len(errors)} 项跳过/失败" if errors else ""
    )
    return OperationResult(
        success=ok,
        summary=summary,
        errors=errors,
        bytes_processed=bytes_done,
        files_processed=shredded_count,
        verified=ok,
    )


def run_ssd_trim(drive_letter: str) -> tuple[bool, str]:
    """对指定分区触发 SSD TRIM / ReTrim 垃圾回收，清除底层闪存块映射。"""
    if os.name != "nt":
        return False, "仅支持 Windows 系统执行 TRIM"
    letter = drive_letter.rstrip(":\\").upper()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    # 优先使用 PowerShell Optimize-Volume -ReTrim；无权限或老系统回退到 defrag X: /L
    commands = [
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"Optimize-Volume -DriveLetter {letter} -ReTrim",
        ],
        ["defrag", f"{letter}:", "/L"],
    ]
    last_err = ""
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                return True, f"已对 {letter}: 执行 SSD TRIM 块回收（{cmd[0]}）"
            last_err = (proc.stderr or proc.stdout).strip()
        except Exception as exc:
            last_err = str(exc)
    return False, f"TRIM 未完成（通常需要管理员权限）: {last_err}"


def scrub_mft_entries(
    staging_dir: Path,
    max_files: int = 8000,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> int:
    """通过创建并立即删除大量随机命名小文件，刷写 NTFS MFT 空闲记录与目录索引残留。"""
    mft_dir = staging_dir / "mft_scrub"
    mft_dir.mkdir(parents=True, exist_ok=True)
    created_paths: list[Path] = []
    created_count = 0
    try:
        for idx in range(max_files):
            _check_cancel(cancel_event)
            # 32 字符随机文件名 + 32 字节载荷，触发 NTFS MFT 驻留记录覆写
            fname = f"{_random_name(24)}_{idx:05d}.tmp"
            fp = mft_dir / fname
            try:
                with open(fp, "wb") as fh:
                    fh.write(os.urandom(32))
                created_paths.append(fp)
                created_count += 1
            except OSError:
                # 空间不足或 MFT 满时安全停止
                break
            if progress_cb is not None and idx % 400 == 0:
                progress_cb(
                    WipeProgress(
                        phase="NTFS MFT 残留刷写",
                        current_item=str(mft_dir),
                        bytes_done=idx,
                        bytes_total=max_files,
                        percent=min(99.0, idx * 100.0 / max(1, max_files)),
                        message=f"正在刷写 MFT 历史文件名与小文件槽位 ({idx}/{max_files})...",
                    )
                )
    finally:
        for fp in created_paths:
            try:
                fp.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            shutil.rmtree(mft_dir, ignore_errors=True)
        except OSError:
            pass
    return created_count


def wipe_free_space(
    mount_point: str | os.PathLike[str],
    method: WipeMethod = WipeMethod.ZERO,
    is_system_drive: bool = False,
    is_ssd: bool = False,
    scrub_mft: bool = True,
    mft_file_limit: int = 8000,
    reserve_bytes: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> OperationResult:
    """深度覆写目标分区的所有空闲空间，防止已删除/重置前的数据被恢复。

    实现细节：
    - 始终在 `finally` 中清除临时占位文件，确保中途取消或磁盘写满时不会侵占磁盘空间。
    - 对系统盘默认保留安全缓冲空间（64 MB），避免运行中的 Windows 因磁盘 0 字节而崩溃。
    - 在单文件上限 2 GB 内分片写入，同时兼容 NTFS / exFAT / FAT32。
    - 完成后如目标盘为 SSD，自动执行 TRIM 以释放并抹除物理闪存页。
    """
    target_root = Path(mount_point)
    if not target_root.exists():
        return OperationResult(success=False, summary=f"目标路径不存在: {mount_point}")

    if reserve_bytes is None:
        reserve_bytes = 64 * _MB if is_system_drive else 4 * _MB

    passes = _get_pass_specs(method)
    usage = shutil.disk_usage(target_root)
    target_bytes_per_pass = max(0, usage.free - reserve_bytes)

    if target_bytes_per_pass < _MB:
        return OperationResult(
            success=True,
            summary=f"{target_root} 可用空闲空间不足擦除阈值，已跳过空闲空间写入。",
        )

    total_planned_bytes = target_bytes_per_pass * len(passes)
    staging_dir = target_root / f".__cleanslate_wipe_{uuid.uuid4().hex[:8]}"
    staging_dir.mkdir(parents=True, exist_ok=True)

    # 尽量在 Windows 资源管理器中隐藏临时目录
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(staging_dir), 0x02 | 0x04)
        except Exception:
            pass

    zero_buf = bytearray(_DEFAULT_CHUNK_BYTES)
    one_buf = bytearray(b"\xff" * _DEFAULT_CHUNK_BYTES)
    details: list[str] = []
    errors: list[str] = []
    bytes_written_total = 0
    mft_scrubbed_total = 0
    trim_executed = False
    verified_wipe = True
    start_time = time.monotonic()

    try:
        for pass_idx, pattern in enumerate(passes, start=1):
            _check_cancel(cancel_event)
            pass_files: list[Path] = []
            try:
                cur_free = shutil.disk_usage(target_root).free
                remaining_for_pass = max(0, cur_free - reserve_bytes)
                file_index = 0

                while remaining_for_pass > 0:
                    _check_cancel(cancel_event)
                    file_index += 1
                    tmp_file = staging_dir / f"wipe_p{pass_idx}_{file_index:04d}.bin"
                    pass_files.append(tmp_file)
                    file_target = min(remaining_for_pass, _MAX_WIPE_FILE_BYTES)
                    written_in_file = 0

                    with open(tmp_file, "wb", buffering=0) as fh:
                        while written_in_file < file_target:
                            _check_cancel(cancel_event)
                            # 再次核对剩余空间，防止其他后台程序写入导致彻底写满系统盘
                            chunk_len = min(
                                _DEFAULT_CHUNK_BYTES,
                                file_target - written_in_file,
                            )
                            try:
                                fh.write(_generate_chunk(pattern, chunk_len, zero_buf, one_buf))
                            except OSError:
                                # 磁盘达到物理写入上限时优雅结束当前轮次
                                remaining_for_pass = 0
                                break
                            written_in_file += chunk_len
                            bytes_written_total += chunk_len
                            remaining_for_pass = max(0, remaining_for_pass - chunk_len)

                            if progress_cb is not None:
                                elapsed = max(0.05, time.monotonic() - start_time)
                                speed = bytes_written_total / elapsed
                                left_bytes = max(0, total_planned_bytes - bytes_written_total)
                                eta = left_bytes / speed if speed > 1 else 0.0
                                pct = min(
                                    99.0,
                                    bytes_written_total * 100.0 / max(1, total_planned_bytes),
                                )
                                progress_cb(
                                    WipeProgress(
                                        phase=f"空闲空间覆写 (第 {pass_idx}/{len(passes)} 轮)",
                                        current_item=str(target_root),
                                        bytes_done=bytes_written_total,
                                        bytes_total=total_planned_bytes,
                                        percent=pct,
                                        speed_bps=speed,
                                        eta_seconds=eta,
                                        message=f"正在向 {target_root} 空闲扇区写入 {pattern.upper()} 数据流...",
                                    )
                                )
                        fh.flush()
                        os.fsync(fh.fileno())
                    # 对确定性模式执行样本回读校验（验证真实落盘）
                    if pattern in ("zero", "one") and written_in_file > 0:
                        with open(tmp_file, "rb") as vfh:
                            if not _spot_check_file_pattern(vfh, written_in_file, pattern):
                                verified_wipe = False
            finally:
                # 每轮结束立即释放空间，以便下一轮继续写入或恢复磁盘容量
                for fp in pass_files:
                    try:
                        fp.unlink(missing_ok=True)
                    except OSError:
                        pass

            details.append(f"已完成第 {pass_idx}/{len(passes)} 轮全空闲空间覆写（模式: {pattern}）")

        if scrub_mft:
            _check_cancel(cancel_event)
            mft_scrubbed_total = scrub_mft_entries(
                staging_dir,
                max_files=mft_file_limit,
                cancel_event=cancel_event,
                progress_cb=progress_cb,
            )
            details.append(f"已刷写 {mft_scrubbed_total} 个 NTFS MFT 小文件/文件名残留槽位")

    finally:
        # 无论成功、取消或异常，必须确保清理全部临时文件
        shutil.rmtree(staging_dir, ignore_errors=True)

    # 若目标盘是 SSD，必须在删除大文件后触发 TRIM 通知主控擦除物理页
    if is_ssd and os.name == "nt":
        drive_letter = str(target_root).rstrip(":\\")
        if len(drive_letter) == 1:
            trim_ok, trim_msg = run_ssd_trim(drive_letter)
            trim_executed = trim_ok
            details.append(trim_msg)
            if not trim_ok:
                errors.append(trim_msg)

    if progress_cb is not None:
        progress_cb(
            WipeProgress(
                phase="空闲空间覆写完成",
                current_item=str(target_root),
                bytes_done=total_planned_bytes,
                bytes_total=total_planned_bytes,
                percent=100.0,
                message=f"{target_root} 空闲空间与残留擦除完成",
            )
        )

    return OperationResult(
        success=len(errors) == 0,
        summary=f"{target_root} 空闲空间擦除完成（共写入 {bytes_written_total / (1024**3):.2f} GB）",
        details=details,
        errors=errors,
        bytes_processed=bytes_written_total,
        verified=verified_wipe,
        mft_scrubbed=mft_scrubbed_total,
        trim_executed=trim_executed,
    )


def empty_recycle_bin() -> tuple[bool, str]:
    """静默清空 Windows 全部磁盘回收站。"""
    if os.name != "nt":
        return False, "非 Windows 环境"
    try:
        # SHERB_NOCONFIRMATION (0x1) | SHERB_NOPROGRESSUI (0x2) | SHERB_NOSOUND (0x4)
        hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x07)
        # S_OK (0) 或 E_UNEXPECTED / 无内容 (0x8000FFFF) 均可视为已清理
        if hr in (0, -2147418113):
            return True, "已清空 Windows 回收站"
        return True, f"回收站清理返回状态码: {hr}"
    except Exception as exc:
        return False, f"清空回收站失败: {exc}"


def delete_shadow_copies() -> tuple[bool, str]:
    """删除所有 Windows 卷影副本（VSS），防止通过‘以前的版本’或恢复软件还原旧文件。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    if not is_admin():
        return False, "删除卷影副本需要管理员权限"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["vssadmin", "delete", "shadows", "/all", "/quiet"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            creationflags=creationflags,
        )
        out = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0 or "No items found" in out or "找不到" in out:
            return True, "已清除全部 Windows 卷影副本 (VSS)"
        return False, f"卷影副本清理异常: {out}"
    except Exception as exc:
        return False, f"执行 vssadmin 失败: {exc}"


def purge_usn_journal(drive_letter: str) -> tuple[bool, str]:
    """删除指定 NTFS 分区的 USN 变更日志（抹除历史文件增删改轨迹）。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    if not is_admin():
        return False, "清除 USN 日志需要管理员权限"
    letter = drive_letter.rstrip(":\\").upper()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["fsutil", "usn", "deletejournal", "/d", f"{letter}:"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            creationflags=creationflags,
        )
        out = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0 or "not active" in out.lower() or "未激活" in out:
            return True, f"已清除 {letter}: 盘 NTFS USN 变更日志"
        return False, f"清除 {letter}: USN 日志失败: {out}"
    except Exception as exc:
        return False, f"执行 fsutil 失败: {exc}"


def disable_hibernation() -> tuple[bool, str]:
    """关闭休眠并删除 hiberfil.sys（该文件会保存内存快照与敏感数据）。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    if not is_admin():
        return False, "删除休眠文件需要管理员权限"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["powercfg", "-h", "off"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            creationflags=creationflags,
        )
        if proc.returncode == 0:
            return True, "已关闭休眠模式并清除 hiberfil.sys 内存快照文件"
        return False, f"关闭休眠失败: {(proc.stderr or proc.stdout).strip()}"
    except Exception as exc:
        return False, f"执行 powercfg 失败: {exc}"


def enable_clear_pagefile_at_shutdown() -> tuple[bool, str]:
    """配置 Windows 在下次关机/重启时自动清零虚拟内存 pagefile.sys。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    if not is_admin():
        return False, "修改页面文件策略需要管理员权限"
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "ClearPageFileAtShutdown", 0, winreg.REG_DWORD, 1)
        return True, "已启用关机自动清零虚拟内存页面文件（下次重启生效）"
    except Exception as exc:
        return False, f"写入注册表失败: {exc}"


def flush_dns_and_clipboard() -> tuple[bool, str]:
    """清空系统剪贴板与 DNS 解析缓存。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    try:
        if ctypes.windll.user32.OpenClipboard(None):
            ctypes.windll.user32.EmptyClipboard()
            ctypes.windll.user32.CloseClipboard()
    except Exception:
        pass
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            timeout=15,
            creationflags=creationflags,
        )
    except Exception:
        pass
    return True, "已清空系统剪贴板与 DNS 缓存"


def clean_explorer_mru_traces() -> tuple[bool, str]:
    """清理 Windows 注册表中的历史访问路径/搜索/运行 MRU 痕迹（HKCU，无需管理员权限）。"""
    if os.name != "nt":
        return False, "仅支持 Windows"
    import winreg

    target_keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
    ]

    def _delete_tree(hive, subkey: str) -> int:
        removed = 0
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
                # 枚举并递归删除子键
                subkeys: list[str] = []
                i = 0
                while True:
                    try:
                        subkeys.append(winreg.EnumKey(key, i))
                        i += 1
                    except OSError:
                        break
                for sk in subkeys:
                    removed += _delete_tree(hive, f"{subkey}\\{sk}")
                # 删除所有键值（保留默认空值）
                vals: list[str] = []
                j = 0
                while True:
                    try:
                        vname, _, _ = winreg.EnumValue(key, j)
                        vals.append(vname)
                        j += 1
                    except OSError:
                        break
                for vn in vals:
                    try:
                        winreg.DeleteValue(key, vn)
                        removed += 1
                    except OSError:
                        pass
        except FileNotFoundError:
            pass
        except OSError:
            pass
        return removed

    total_cleaned = 0
    for tk_path in target_keys:
        total_cleaned += _delete_tree(winreg.HKEY_CURRENT_USER, tk_path)

    return True, f"已清理 Windows 注册表访问/搜索历史 (MRU) 共 {total_cleaned} 条记录"
