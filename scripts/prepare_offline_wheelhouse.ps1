# Download pinned offline wheelhouse for air-gapped build machines
param([string]$PythonExe = "python", [string]$WheelDir = ".\wheelhouse")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
New-Item -ItemType Directory -Force -Path $WheelDir | Out-Null
& $PythonExe -m pip download -r requirements-windows.txt pyinstaller -d $WheelDir
Write-Output "WHEELHOUSE_READY=$WheelDir"
