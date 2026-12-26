# Build Windows standalone executable bundles (GUI, Agent, Console) via PyInstaller
param([string]$BuildPython = ".build_venv\Scripts\python.exe", [string]$Version = "1.3.0-RC3")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
if (-not (Test-Path $BuildPython)) { throw "Build python not found: $BuildPython" }
$OutDir = Join-Path $Root "release\$Version\Windows\Standalone"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
& $BuildPython -m PyInstaller --noconfirm --clean --distpath $OutDir --workpath (Join-Path $Root "build\gui") packaging\CyberShield-Sentinel-Pro.spec
Write-Output "STANDALONE_BUILT=$OutDir"
