# Sensitive Data Protection & Encryption (v1.4.0-SECURITY-PREVIEW)

- **Classifications:** `PUBLIC`, `INTERNAL`, `CONFIDENTIAL` (serials, ownership, LAN identities, router metadata, incidents, photos), `RESTRICTED` (auth secrets, private/encryption keys, recovery codes).
- **Encrypted Backups:** `cybershield/security/encrypted_backup.py` encrypts verified SQLite backups with **AES-256-GCM** (`PBKDF2-HMAC-SHA256`, 210,000 iterations, random 16-byte salt & 12-byte nonce) and wipes the temp plaintext copy after encryption.
- **SQLite Database Encryption:** Standard SQLite WAL remains active (SQLCipher is NOT bundled yet — honestly flagged `NOT_CONFIGURED` in Self-Diagnostics). Use OS full-disk encryption (BitLocker/LUKS) plus AES-256-GCM encrypted backups until SQLCipher packaging is validated.
