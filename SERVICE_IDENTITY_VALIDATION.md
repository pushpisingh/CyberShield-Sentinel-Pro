# Service Identity & Windows DPAPI Validation — v1.4.0-SECURITY-RC1

## Key Ownership Model
- `KeyManager` records `owner_identity` (`DOMAIN\user` via `current_os_identity()`) for every registered key purpose in `key_registry.json`.
- Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` with user scope `flags=0`) binds each protected key blob and each TOTP secret blob (`admin_accounts.totp_secret_blob`) to the Windows user/service identity that created it.
- In standalone desktop mode, the desktop user owns the keys in `%LOCALAPPDATA%\CentorionConsultancies\CyberShieldSentinelPro\keys`.
- When running `CyberShield-Agent.exe` as a dedicated service account, the GUI requests authorized operations via loopback authenticated IPC (`127.0.0.1` token + replay nonce + RBAC session token) instead of reading service-owned keys directly.

## Validation Status
- **Standard desktop user DPAPI roundtrip & tamper rejection:** `PASS` (`test_key_manager_dpapi_corrupted_ciphertext_rejected`).
- **Session lock / logout isolation:** Background agent continues operating when desktop UI locks or logs out.
- **Agent service reboot & pre-login startup (`G8`):** `PENDING_SERVICE_INSTALL` (SCM/systemd templates ready; live Windows Service install under a separate service account has not been executed on this host).
- **Cross-user Windows account decryption check:** Not executed on a second Windows account yet (`PENDING_MANUAL_VALIDATION`).
