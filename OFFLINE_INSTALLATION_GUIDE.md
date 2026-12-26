# Offline Installation Guide (v1.2.0)

## Editions Prepared
- **Standalone Windows:** `packaging\launch_windows.bat` + `packaging\CyberShield-Sentinel-Pro.spec` (PyInstaller spec)
- **Portable Audit Edition:** `packaging\launch_portable.bat` (sets isolated `CYBERSHIELD_DATA_DIR`, zero service installation, read-only default)
- **Linux Desktop & Agent:** `packaging\cybershield-agent.service` + `packaging\build_pyinstaller.sh`

## Offline Launch Commands
```powershell
cd d:\ecomlisting\CyberShield-Sentinel-Pro
& "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe" main.py
& "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe" agent_main.py
& "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe" console_main.py --host 127.0.0.1 --port 8443
```

*Note: Compiled `.exe` and `.deb` binary installers have NOT been built yet (no code-signing certificate configured; PyInstaller/dpkg build-host runs pending).*
