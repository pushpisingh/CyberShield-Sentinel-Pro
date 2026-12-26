# Key Lifecycle & Service Identity Report — v1.4.0-SECURITY-RC2

## Verified Key Lifecycle Controls (`cybershield/security/key_manager.py`, `84.8%` cov)
- **7 isolated purposes:** `endpoint_auth`, `admin_auth`, `checkpoint_signing`, `backup_protection`, `db_encryption`, `policy_verify`, `update_verify`.
- **Active protection level on Windows:** `LEVEL_B_OS_PROTECTED` (DPAPI `CryptProtectData` / `CryptUnprotectData` bound to the owning Windows user/service identity recorded in `key_registry.json`).
- **Atomic writes:** `.tmp` + `os.replace()`.
- **Binary fidelity:** Zero `.strip()` corruption; verified with `\x00` and `\x0c` bytes.
- **No silent regeneration:** Missing key file with existing registry entry raises `KeyUnavailableError(..., reason="missing_existing_key")`.
- **Corruption detection:** Empty file raises `corrupted_key`; corrupted DPAPI ciphertext raises `dpapi_unprotect_failed`.
- **Version archival:** `rotate_key()` archives previous blobs (`{purpose}.v{n}.key.bin`) and `load_key_version()` verifies historical material.
- **Anti-silent-downgrade:** Refuses downgrading a `LEVEL_A_HARDWARE_BACKED` entry to software protection without `allow_downgrade=True`.

## Pending Native Validations
- `LEVEL_A_HARDWARE_BACKED` (Windows CNG / TPM 2.0): `HARDWARE_VALIDATION_PENDING`.
- Dedicated Windows Service account reboot & cross-user DPAPI denial: `PLATFORM_VALIDATION_PENDING`.
