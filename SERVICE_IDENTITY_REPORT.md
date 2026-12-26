# Service Identity Report — v1.4.0-SECURITY-RC2

## Deployment Model & Key Ownership
- **GUI (`CyberShield-Sentinel-Pro.exe`):** Standard desktop user context; data dir `%LOCALAPPDATA%\CentorionConsultancies\CyberShieldSentinelPro` (overrideable via `CYBERSHIELD_DATA_DIR`).
- **Background Agent (`CyberShield-Agent.exe`):** GUI-independent process communicating over loopback authenticated IPC (`127.0.0.1`, bearer token + replay nonce + optional RBAC session token).
- **Management Console (`CyberShield-Console.exe`):** Disabled by default; binds loopback `127.0.0.1` unless explicitly configured, enforces mandatory mutual TLS (`CERT_REQUIRED`) and peer certificate CN == `endpoint_id`.
- **Credential Ownership:** Windows DPAPI blobs record `owner_identity` (`DOMAIN\user`) in `key_registry.json`.

## Status
- **Standard desktop DPAPI roundtrip & tamper rejection:** `VERIFIED`.
- **GUI lock/logout isolation (agent stays alive):** `VERIFIED` (architecture + IPC tests).
- **Live Windows Service install, pre-login startup, logout, and reboot (`G8`):** `PLATFORM_VALIDATION_PENDING` (SCM/systemd templates ready; live service account installation not executed on this host).
- **Second Windows user DPAPI denial check:** `PLATFORM_VALIDATION_PENDING`.
