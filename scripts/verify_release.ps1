# Verify SHA256SUMS.txt integrity for a release folder
param([string]$ReleaseDir = "release\1.3.0-RC3")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dir = Join-Path $Root $ReleaseDir
$SumsFile = Join-Path $Dir "SHA256SUMS.txt"
if (-not (Test-Path $SumsFile)) { throw "SHA256SUMS.txt not found at $SumsFile" }
$Fail = 0
Get-Content $SumsFile | ForEach-Object {
    if ($_ -match "^([0-9a-fA-F]{64})\s+(.+)$") {
        $Exp = $Matches[1].ToLower()
        $Rel = $Matches[2]
        $Full = Join-Path $Dir $Rel
        $Act = (Get-FileHash $Full -Algorithm SHA256).Hash.ToLower()
        if ($Exp -ne $Act) { Write-Error "MISMATCH: $Rel"; $Fail++ }
    }
}
if ($Fail -gt 0) { exit 1 }
Write-Output "ALL_CHECKSUMS_VERIFIED=OK"
