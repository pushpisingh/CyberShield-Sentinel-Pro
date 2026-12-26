# Key Management (v1.4.0-SECURITY-PREVIEW)

Module: `cybershield/security/key_manager.py`.
- **7 Separate Key Purposes:** `endpoint_auth`, `admin_auth`, `checkpoint_signing`, `backup_protection`, `db_encryption`, `policy_verify`, `update_verify`.
- **Protection Levels:**
  - `LEVEL_A_HARDWARE_BACKED` (reserved for TPM/CNG Platform Crypto Provider where elevated & available)
  - `LEVEL_B_OS_PROTECTED` (active on Windows via **DPAPI `CryptProtectData`**; POSIX `0600` on Linux)
  - `LEVEL_C_PORTABLE_PROTECTED` (portable mode)
  - `LEVEL_D_UNAVAILABLE`
- **Anti-Silent-Downgrade:** Refuses downgrading an existing `LEVEL_A` key to software storage without explicit override.
- **Rotation:** `rotate_key(purpose)` increments key version metadata and persists rotation timestamp.
