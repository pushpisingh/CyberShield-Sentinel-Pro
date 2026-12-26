# Enterprise Deployment Guide (v1.3.0)

Supported deployment modes:
1. **Standalone Desktop** (`main.py`) — zero listening ports open by default.
2. **Portable Audit Edition** (`dist/CyberShield-Sentinel-Pro-1.3.0-Portable.zip` + `packaging/launch_portable.bat`) — isolated data directory, zero privileged service installed.
3. **Background Endpoint Agent** (`agent_main.py`) — independent of GUI, authenticated loopback IPC with replay protection.
4. **Central LAN Management Console** (`console_main.py`) — optional internal LAN server enforcing mandatory ECDSA mTLS (`CERT_REQUIRED`).
