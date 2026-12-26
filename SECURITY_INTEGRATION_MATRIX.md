# Security Integration Matrix — v1.4.0-SECURITY-RC1

Audit of all 9 Sprint 8 security modules after Sprint 9 production integration across GUI (`main.py`), headless agent (`agent_main.py`), mTLS console (`console_main.py`), and compiled Windows x64 binaries.

| Module | Imported in Production | Initialized by `SecurityRuntime` | Works Offline | Works Without GUI | Compiled Binary Verified | Backend Auth Enforced | Status |
|---|---|---|---|---|---|---|---|
| `security/key_manager.py` | Yes (`runtime.py`) | Yes | Yes | Yes | Yes (`GUI`, `Agent`, `Console`) | Yes (`manage_certificates`) | `ACTIVE` (`LEVEL_B` DPAPI; `LEVEL_A` TPM `NATIVE_VALIDATION_PENDING`) |
| `security/app_integrity.py` | Yes (`runtime.py`, `agent_main.py`, `console_main.py`) | Yes (startup check) | Yes | Yes | Yes (`203`/`51`/`55` files checked) | N/A (read-only verification) | `VERIFIED` (dev manifest; publisher signing `NOT_CONFIGURED`) |
| `security/admin_auth.py` | Yes (`runtime.py`, `security_dialogs.py`, `agent_main.py`) | Yes (DB-backed) | Yes | Yes | Yes | Yes (`require_permission`) | `VERIFIED` (bootstrap until first account created) |
| `security/dual_control.py` | Yes (`runtime.py`, `security_command_center.py`) | Yes | Yes | Yes | Yes | Yes (`dual_approve` + binding) | `INTEGRATED` (optional; off by default) |
| `security/policy_signing.py` | Yes (`runtime.py`, `security_command_center.py`) | Yes (`SignedPolicyStore`) | Yes | Yes | Yes | Yes (`sign_policies`) | `INTEGRATED` (unsigned default rules until policy imported) |
| `security/checkpoints.py` | Yes (`runtime.py`, `agent_main.py`, `security_command_center.py`) | Yes (`CheckpointManager`) | Yes | Yes | Yes (startup checkpoint created) | Yes (`manage_backups`) | `ACTIVE` (local default; external export supported) |
| `security/encrypted_backup.py` | Yes (`security_command_center.py`) | Yes (`backup_history`) | Yes | Yes | Yes (`425.0 ms` verified) | Yes (`manage_backups`) | `INTEGRATED` (AES-256-GCM ready; user-triggered) |
| `security/input_guards.py` | Yes (`console_main.py`, `security_command_center.py`) | Yes | Yes | Yes | Yes | N/A (boundary guard) | `ACTIVE` |
| `security/self_diagnostics.py` | Yes (`runtime.py`, `agent_main.py`, `security_command_center.py`) | Yes (`20` live checks) | Yes | Yes | Yes (`diag_count: 20` via IPC) | Yes (`view_audit` on IPC) | `VERIFIED` |

## Additional Enterprise Modules Wired in Sprint 9
Inside **Module 18 (`Endpoint Management`) → `EnterpriseControlsWidget`**:
- `assets/registry.py` (`AssetRegistry`) — `INTEGRATED`
- `integrity/change_management.py` (`ChangeManagement`) — `INTEGRATED`
- `services/scheduler.py` (`IntegrityScheduler`) — `INTEGRATED`
- `integrity/coverage_matrix.py` (`compute_coverage_matrix`) — `INTEGRATED`
- `intelligence/policy_profiles.py` (`PolicyProfileManager`, 10 profiles) — `INTEGRATED` (Module 20 Tab 6 & Setup Wizard)
