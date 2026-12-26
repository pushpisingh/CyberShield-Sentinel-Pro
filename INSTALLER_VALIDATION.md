# Installer & Distribution Validation (v1.3.0)

## Built Artifacts
- **Portable ZIP:** `dist/CyberShield-Sentinel-Pro-1.3.0-Portable.zip`
  - **SHA-256:** `7bba425bc6ba299027ea9fd8d7f4c93a6e7f0c338647d8cb11c11d70a00b9a12`
  - **Sidecar:** `dist/CyberShield-Sentinel-Pro-1.3.0-Portable.zip.sha256`

## Pending Native Builds (Not Installed / Not Signed)
- `CyberShield-Sentinel-Pro-1.3.0-Windows-x64.exe` — `PyInstaller` is not currently installed in this offline Python environment (`No module named PyInstaller`); `.spec` file is ready under `packaging/CyberShield-Sentinel-Pro.spec`.
- `cybershield-sentinel-pro_1.3.0_amd64.deb` — requires Linux `dpkg-deb` build host.
- Code signing — no signing certificate configured; artifacts are unsigned.
