# Platform Hardening Guide (v1.4.0-SECURITY-PREVIEW)

## Windows Hardening
- DPAPI (`CryptProtectData` / `CryptUnprotectData`) protects local purpose-separated keys (`LEVEL_B_OS_PROTECTED`).
- Loopback IPC restricted strictly to `127.0.0.1` with bearer token + ±60 s timestamp + nonce replay guard.
- Standard-user desktop GUI default; writable user data directory isolated from program files.

## Linux Hardening
- `packaging/cybershield-agent.service` enables `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, and scoped `ReadWritePaths=/var/lib/cybershield-sentinel-pro`.
- Key files written with POSIX mode `0600` where supported.
- Live Linux host validation remains `PENDING_NATIVE_PLATFORM`.
