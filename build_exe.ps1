# 一键将 CleanSlate 打包为独立单文件 Windows EXE（需安装 pyinstaller）
# 用法：powershell -ExecutionPolicy Bypass -File .\build_exe.ps1

$ErrorActionPreference = "Stop"

Write-Host "检查 PyInstaller..." -ForegroundColor Cyan
python -m PyInstaller --version | Out-Null

Write-Host "开始打包 CleanSlate.exe (含 UAC 提权选项可选)..." -ForegroundColor Cyan
python -m PyInstaller `
    --noconfirm `
    --onefile `
    --windowed `
    --name "CleanSlate" `
    main.py

Write-Host "打包完成！输出文件位置: dist\CleanSlate.exe" -ForegroundColor Green
