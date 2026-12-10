# 编译 CODGeofence.exe（单文件、启动时请求管理员权限，机房库和 IP 段数据打包在内）
# 用法：pip install pyinstaller；然后 ./build.ps1   （可用 -Python 指定 python 路径）
param([string]$Python = "python")
Set-Location $PSScriptRoot
$common = @("--noconfirm", "--onefile", "--noconsole", "--log-level", "WARN",
            "--add-data", "geofence_seed.json;.", "--add-data", "geofence_ranges.json;.")

& $Python -m PyInstaller @common --uac-admin --name CODGeofence cod_geofence.py
if ($LASTEXITCODE -ne 0) { Write-Error "PyInstaller 失败"; exit 1 }

# 自检：确认数据文件已打包进去（--smoke 不需要管理员，写出检查结果后退出）
& $Python -m PyInstaller @common --name CODGeofence_smoke --distpath build/smoke cod_geofence.py
if ($LASTEXITCODE -ne 0) { Write-Error "自检版编译失败"; exit 1 }
$report = Join-Path $PWD "build/smoke_report.txt"
Start-Process "build/smoke/CODGeofence_smoke.exe" -ArgumentList "--smoke", "`"$report`"" -Wait
Get-Content $report -Encoding UTF8
if (-not (Select-String -Path $report -Pattern "^dcs=\d+" -Quiet) -or (Select-String -Path $report -Pattern "ERROR" -Quiet)) {
    Write-Error "自检失败"; exit 1
}

$hash = (Get-FileHash dist/CODGeofence.exe -Algorithm SHA256).Hash
"SHA256  $hash" | Tee-Object dist/CODGeofence.exe.sha256.txt
