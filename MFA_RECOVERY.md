# Offline Multi-Factor Authentication & Recovery — v1.4.0-SECURITY-RC1

## Implementation
- **Standard:** RFC 6238 TOTP (`HMAC-SHA1`, 30-second step, 6 digits, `±1` step skew window) in `cybershield/security/admin_auth.py`.
- **Zero internet dependency:** Completely offline enrollment and verification.
- **Secret protection:** On Windows, TOTP seeds are protected at rest using DPAPI (`CryptProtectData`) in `admin_accounts.totp_secret_blob` (`totp_protected = 1`).
- **Audit hygiene:** Plaintext TOTP seeds and recovery codes are **never** written to logs, audit records, or reports.

## Replay Prevention
- Every accepted 30-second counter `(username, counter)` is persisted in SQLite table `totp_used_codes`.
- Submitting the same TOTP code again within the same window returns `totp_replay` and is logged as `login_failed` / `reauth_failed`.

## Recovery Codes & Lost Authenticator Procedure
1. During account creation or MFA replacement, **3 one-time recovery codes** are generated and shown **once**.
2. Only PBKDF2 hashes of those codes are stored in `admin_accounts.recovery_hashes_json`.
3. To reset a password with a recovery code, use **Sign In → Recover with Code** (`recover_account()`). The consumed code is permanently removed from the list.
4. For a lost authenticator device, an authorized `System Administrator` / `Security Administrator` uses **Security Command Center → 4. Authentication → Enroll / Replace MFA** to issue a new seed and fresh recovery codes.
5. No universal backdoor recovery password exists.
