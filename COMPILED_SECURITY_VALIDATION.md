# Compiled Security Validation — v1.4.0-SECURITY-RC1

Validated directly against freshly compiled PyInstaller `6.22.3` (`Python 3.14.11`, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64) binaries in `release/1.4.0-SECURITY-RC1/`. Previous `1.3.0-RC4` binaries were NOT repackaged.

## Artifact Sizes & Checksums (`SHA256SUMS.txt` verified)
| Artifact | Size | SHA-256 |
|---|---|---|
| `Windows/Standalone/CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC1/CyberShield-Sentinel-Pro.exe` | `6.3 MB` (`124.57 MB` bundle) | `b67d47d389885f5deb4af9a341627e7b026eccf5ee4d4434144a3efb33d43f41` |
| `Windows/Agent/CyberShield-Agent-1.4.0-SECURITY-RC1/CyberShield-Agent.exe` | `2.99 MB` (`34.75 MB` bundle) | `1c7d9efd10550ac1e507f4847bd7d9daa3e648e3b63e9c661cf9e95b797e146c` |
| `Windows/Console/CyberShield-Console-1.4.0-SECURITY-RC1/CyberShield-Console.exe` | `3.8 MB` (`35.93 MB` bundle) | `54a550763f26e6d01fb7b35c011dfe305fa40cd0cb978c8119ab0cf1b6c62026` |
| `Windows/Portable/CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC1-Portable-x64.zip` | `53.85 MB` (`205` files) | `3016abd7aea69ee857d429075494a00129a86e20be2cbf85622367cc114e330f` |
| `Source/CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC1-Source.zip` | `370,749` bytes (`240` files) | `672d7634a58eda791418a83ad401a1bea302f2d4058d542dee5fb7a65674f4b8` |

*Unsigned development build: `Authenticode` code signing is `NOT_CONFIGURED`. Development Ed25519 manifests ship only the public anchor (`release_manifest.pub.pem`); ephemeral signing private keys were never written to `release/` or ZIPs.*

## Live Compiled Execution Results (Unicode + Space Path)
Test path: `build/RC1 Smoke Test/Äöü CyberShield/` with isolated `CYBERSHIELD_DATA_DIR`.

1. **GUI (`CyberShield-Sentinel-Pro.exe`, extracted from Portable x64 ZIP):**
   - `alive: true`, `startup_db_s: 9.03 s`, **`rss_mb: 107.77 MB`** (target `< 220 MB`).
   - Database created with **`53` total SQLite tables**, including all 7 migration v3 tables (`admin_accounts`, `admin_sessions`, `backup_history`, `dual_control_requests`, `evidence_checkpoints`, `signed_policy_history`, `totp_used_codes`).
   - Manifest verification: **`DEVELOPMENT_MANIFEST_VERIFIED`** (`203` files, `pub_auth=False`, `1072.5 ms`).
2. **Agent (`CyberShield-Agent.exe`):**
   - `alive: true`, **`rss_mb: 42.52 MB`** (target `< 80 MB`).
   - Loopback IPC `ping`: `ok: true`, `manifest_status: DEVELOPMENT_MANIFEST_VERIFIED` (`51` files, `282.8 ms`).
   - Loopback IPC `policy_status`: `ok: true`.
   - Loopback IPC `security_diagnostics`: `ok: true`, **`20` live diagnostic rows**.
3. **Console (`CyberShield-Console.exe --host 127.0.0.1 --port 18443`):**
   - `alive: true`, **`rss_mb: 46.48 MB`**, `ca_created: true`, `tls_port_listening: true`.
   - Manifest verification: **`DEVELOPMENT_MANIFEST_VERIFIED`** (`55` files, `290.3 ms`).

## Secret-Leak Check
Automated ZIP audit confirmed zero `.key`, `.key.pem`, `.pfx`, `.p12`, `.db`, or `.sqlite` files inside either `Portable-x64.zip` or `Source.zip`.
