# Zip verified Windows standalone bundle into genuine Python-free Portable x64 archive
param([string]$Version = "1.3.0-RC3")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Src = Join-Path $Root "release\$Version\Windows\Standalone\CyberShield-Sentinel-Pro-$Version"
if (-not (Test-Path $Src)) { throw "Standalone bundle not found: $Src" }
$PortDir = Join-Path $Root "release\$Version\Windows\Portable"
New-Item -ItemType Directory -Force -Path $PortDir | Out-Null
$Zip = Join-Path $PortDir "CyberShield-Sentinel-Pro-$Version-Portable-x64.zip"
if (Test-Path $Zip) { Remove-Item $Zip -Force }
Compress-Archive -Path "$Src\*" -DestinationPath $Zip -Force
$Hash = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLower()
"$Hash  $(Split-Path -Leaf $Zip)" | Out-File -Encoding ascii "$Zip.sha256"
Write-Output "PORTABLE_X64_READY=$Zip"
Write-Output "SHA256=$Hash"
