# Backup & Recovery Validation — v1.4.0-SECURITY-RC1

## Capabilities Integrated
- **Encrypted backup (`create_encrypted_backup`):** Consistent SQLite online backup encrypted with authenticated **AES-256-GCM** (`PBKDF2-HMAC-SHA256`, `210,000` iterations, magic header `CSBAK1`, random 16B salt + 12B nonce). Temporary plaintext SQLite copy and sidecar are removed in `finally:`.
- **Isolated restore verification (`verify_encrypted_backup`):** Decrypts into an isolated temporary directory, verifies `PRAGMA integrity_check`, counts rows across `security_events`, `hardware_devices`, and `trusted_baselines`, and checks the HMAC event chain when the HMAC key is supplied.
- **Persistent history (`backup_history`):** Tracks encrypted flag, SHA-256 digest, size, creator, `verification_status`, and `verified_restore_at`.
- **Recovery Readiness indicator (`recovery_readiness_status`):** Honestly reports `NOT_VERIFIED` until at least one representative isolated restore test succeeds (`RECOVERY_READY`).
- **Credential hygiene:** Backup passphrases are collected via masked password dialogs (`QLineEdit.Password`) and never logged or written to audit records.

## GUI Integration
Hosted in **Module 20 (`System Health`) → Tab 9 (`Backup & Recovery`)**, guarded by backend permission `manage_backups`.
