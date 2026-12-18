# CleanSlate 净盘护卫（Windows 换机防数据恢复安全擦除工具）

面向准备换电脑、转卖或回收旧电脑的用户，防止仅通过普通删除或“快速重置”后，被 Recuva / DiskGenius / R-Studio 等数据恢复软件找回隐私信息。

## 直接下载运行（无需 Python）

**[下载 CleanSlate.exe（v1.0.0）](https://github.com/Agoinn/CleanSlate/releases/download/v1.0.0/CleanSlate.exe)** — 双击即可运行的单文件可执行程序（约 11 MB，Windows 10/11 x64）。

## 核心功能

1. **一站式换机清理**：
   - 只读扫描常见高危隐私位置（浏览器历史/Cookie/保存密码、资源管理器缩略图缓存、崩溃转储、SSH 私钥、Git/云凭据，以及可选的微信/QQ/个人目录）。
   - 支持单轮清零（NIST SP 800-88）、高熵随机覆写、DoD 5220.22-M 三轮深度覆写，并在删除前混淆重命名以抹除 MFT 文件名记录。
   - 一键执行 Windows 系统级防恢复加固：清空回收站、删除卷影副本（VSS）、清除 NTFS USN 变更日志、关闭休眠删除 `hiberfil.sys`、启用关机清零 `pagefile.sys`。
2. **重置后防恢复深擦（不删现有文件）**：
   - 适用于已经用 Windows 自带“重置此电脑”或手动删完文件后的二次兜底。
   - 自动识别 SSD / HDD 介质，向已删除数据所在的空闲空间写入覆盖流，刷写 NTFS MFT 小文件槽位，并在完成后自动对 SSD 触发 `TRIM` 回收物理闪存页。
3. **文件/文件夹强力粉碎机**：
   - 自定义粉碎敏感文档或文件夹，内置系统关键路径保护护栏（严禁误删 `Windows`、`Program Files`、盘符根目录等）。
4. **换机体检与系统重置联动**：
   - 自动检测 BitLocker、卷影副本、休眠文件及页面文件清零策略，提供完整换机防恢复 SOP 与 Windows 重置入口。

## 运行方式

```powershell
# 直接启动桌面图形界面（无外部运行库依赖，Python 3.10+ 标准库即可运行）
python main.py

# 命令行体检
python main.py --audit
```

## 打包为独立 EXE（供无 Python 环境的旧电脑直接运行）

```powershell
pip install pyinstaller
powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
```
