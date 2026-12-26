# Database Confidentiality Assessment — v1.4.0-SECURITY-RC1

## Current Protection Status (Honest Reporting)
`detect_db_confidentiality()` in `cybershield/security/runtime.py` inspects the runtime environment dynamically and reports:
- **Live SQLite database at rest:** **Standard SQLite WAL (NOT encrypted at rest by default).**
- **SQLCipher driver (`sqlcipher3` / `pysqlcipher3`):** Not bundled in the current Python 3.14.11 Windows environment (`sqlcipher_driver_available: false`).
- **Encrypted backups:** **ACTIVE** — AES-256-GCM with `PBKDF2-HMAC-SHA256` (`210,000` iterations, random 16-byte salt and 12-byte nonce, temporary plaintext cleanup).
- **Recommended deployment control:** Enable OS full-disk encryption (**BitLocker** on Windows, **LUKS** on Linux) for live database confidentiality until a verified, wheel-compatible Python 3.14 SQLCipher build is validated.

## Compatibility Evaluation Notes
- No unverified or custom database encryption scheme was introduced.
- All SQLite WAL indexes, migrations (`v1 → v2 → v3`), HMAC chains (`security_events`, `event_enrichments`, `administrative_audit`), and backup/restore integrity checks remain fully intact.
- Opt-in live database encryption migration remains **deferred** until a licensed, offline-installable, PyInstaller-tested SQLCipher provider is available for Python 3.14 / Windows x64.
