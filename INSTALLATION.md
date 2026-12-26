# CyberShield Sentinel Pro — Installation & Launch Guide

## Prerequisites
- Python 3.11+ (verified on Python 3.14.11 on Windows 10)
- Offline packages installed from `requirements-windows.txt` (Windows) or `requirements-linux.txt` (Linux)

## Install Dependencies
```powershell
# Windows
python -m pip install -r requirements-windows.txt

# Linux
python3 -m pip install -r requirements-linux.txt

# Tests & Coverage
python -m pip install -r requirements-dev.txt
```

## Launch Commands
```powershell
# 1. Desktop GUI (PySide6, 22 modules, Dark/Light themes)
python main.py
# or double-click: packaging\launch_windows.bat

# 2. Headless Background Monitoring Agent (standalone + loopback IPC)
python agent_main.py

# 3. Optional Central LAN Management Console (mandatory mTLS)
python console_main.py --host 127.0.0.1 --port 8443
```

## Service Installation (Optional, Requires Explicit Authorization)
- **Windows SCM (`pywin32`):**
  - `python -m cybershield.services.windows_service install`
  - `python -m cybershield.services.windows_service start`
  - `python -m cybershield.services.windows_service stop`
  - `python -m cybershield.services.windows_service remove`
- **Linux `systemd`:**
  - Copy [packaging/cybershield-agent.service](packaging/cybershield-agent.service) to `/etc/systemd/system/` and run `sudo systemctl enable --now cybershield-agent`.

## Packaging Status
Scripts are provided in `packaging/` (`launch_windows.bat`, `build_pyinstaller.sh`, `cybershield-agent.service`). Native compiled `.exe` / `.deb` binaries have not been built yet on dedicated release hosts.
