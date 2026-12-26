# Install dependencies offline from prepared wheelhouse directory
param([string]$PythonExe = "python", [string]$WheelDir = ".\wheelhouse")
$ErrorActionPreference = "Stop"
& $PythonExe -m pip install --no-index --find-links=$WheelDir -r requirements-windows.txt pyinstaller
