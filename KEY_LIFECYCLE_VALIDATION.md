# Protected Key Lifecycle Validation — v1.4.0-SECURITY-RC1

## Purpose-Separated Keys (`KEY_PURPOSES`)
`KeyManager` (`cybershield/security/key_manager.py`) isolates seven distinct key purposes:
1. `endpoint_auth`
2. `admin_auth`
3. `checkpoint_signing`
4. `backup_protection`
5. `db_encryption`
6. `policy_verify`
7. `update_verify`

## Hardening Properties Verified in Sprint 9
- **Atomic writes:** Key files and `key_registry.json` write to `.tmp` then `os.replace()` to prevent partial/truncated files on crash.
- **No silent regeneration of missing keys:** If `key_registry.json` records a key whose file is missing, `KeyManager` raises `KeyUnavailableError(..., reason="missing_existing_key")` instead of silently overwriting historical verification keys.
- **Corrupted/empty key detection:** Empty files raise `corrupted_key`; invalid DPAPI blobs raise `dpapi_unprotect_failed`.
- **Version archival on rotation:** `rotate_key()` archives the previous key blob as `{purpose}.v{n}.key.bin` and supports historical verification via `load_key_version(purpose, version)`.
- **Binary fidelity:** Fixed in Sprint 8 (`crypto.py` no longer calls `.strip()` on raw key bytes); verified with zero bytes and `\x0c` whitespace bytes in Sprint 9 (`test_hmac_key_preserves_whitespace_and_zero_bytes`).
- **Anti-silent-downgrade:** Refuses downgrading a `LEVEL_A_HARDWARE_BACKED` key entry to software protection without explicit `allow_downgrade=True`.

## Active Protection Levels
- `LEVEL_A_HARDWARE_BACKED` — `PENDING_HARDWARE` (requires elevated host + TPM 2.0/CNG validation)
- `LEVEL_B_OS_PROTECTED` — **ACTIVE on Windows** via DPAPI (`CryptProtectData` / `CryptUnprotectData`)
- `LEVEL_C_PORTABLE_PROTECTED` — explicitly configured portable mode
- `LEVEL_D_UNAVAILABLE` — OS protection provider unavailable
