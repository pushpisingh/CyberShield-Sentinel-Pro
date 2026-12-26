# Prepare isolated online build venv for CyberShield Sentinel Pro v1.3.0-RC3
param([string]$PythonExe = "python")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$VenvDir = Join-Path $Root ".build_venv"
if (-not (Test-Path $VenvDir)) {
    & $PythonExe -m venv $VenvDir
}
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip
& $VenvPy -m pip install -r requirements-windows.txt pyinstaller
Write-Output "BUILD_VENV_READY=$VenvPy"
