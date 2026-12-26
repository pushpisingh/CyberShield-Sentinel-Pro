# Compile Inno Setup installer (requires ISCC.exe installed on build machine)
param([string]$Version = "1.3.0-RC3")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Iscc = Get-Command iscc -ErrorAction SilentlyContinue
if (-not $Iscc) {
    $Cand = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    if (Test-Path $Cand) { $Iscc = $Cand } else { throw "Inno Setup (ISCC.exe) not installed. Use packaging\CyberShield-Sentinel-Pro.iss once installed." }
}
& $Iscc (Join-Path $Root "packaging\CyberShield-Sentinel-Pro.iss")
