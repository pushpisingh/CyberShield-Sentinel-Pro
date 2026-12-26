# Authentication & Authorization Security — v1.4.0-SECURITY-PREVIEW

## Overview
CyberShield Sentinel Pro enforces offline administrator authentication and role-based authorization without external identity providers, internet connectivity, or hardcoded backdoor credentials.

- **Implementation:** `cybershield/security/admin_auth.py` and `cybershield/security/dual_control.py`
- **Password hashing:** `hash_password` / `verify_password` (PBKDF2 via `cybershield/security/authentication.py`)
- **Offline MFA:** Standard RFC 6238 TOTP (`HMAC-SHA1`, 30-second step, 6 digits, configurable `±1` step skew window)
- **Session lifecycle:** Cryptographically random URL-safe tokens (`secrets.token_urlsafe(24)`) with explicit TTL expiry (default `1800 s`)
- **Brute-force protection:** Configurable failed-attempt rate limiting (default `5` failures → `60 s` lockout)
- **Account recovery:** Three one-time, hashed recovery codes generated per account (`secrets.token_hex(6)`); each code is consumed upon successful reset. Zero universal recovery passwords exist.

## Role Matrix (`EXTENDED_ROLES`)
| Role | Permitted Actions |
|---|---|
| `System Administrator` | `*` (full administrative scope) |
| `Security Administrator` | `view_dashboard`, `view_inventory`, `approve_baselines`, `approve_devices`, `edit_policies`, `sign_policies`, `manage_backups`, `manage_endpoints`, `dual_approve`, `view_audit`, `manage_investigations`, `export_reports` |
| `Security Analyst` | `view_dashboard`, `view_inventory`, `acknowledge_alerts`, `manage_investigations`, `record_inspections`, `import_configs`, `import_firmware_refs`, `export_reports` |
| `Read-Only Auditor` | `view_dashboard`, `view_inventory`, `view_audit`, `view_reports` |
| `Maintenance Operator` | `view_dashboard`, `view_inventory`, `record_inspections`, `request_change` |

## Optional Dual-Control Approval
`DualControlManager` persists sensitive change requests in `dual_control_requests` with requester identity, justification, expiration timestamp, and HMAC audit logging.

- **Self-approval prohibition:** `approver.lower() == requester.lower()` raises `PermissionError`.
- **Expiration & finality:** Expired or already-decided (`approved` / `rejected` / `expired`) requests cannot be re-decided.
- **Standalone operation:** Dual control is optional so single-administrator standalone deployments remain usable.

## Verification & Integration Status
- Unit-tested in `tests/test_sprint8_security_hardening.py` (`test_admin_auth_totp_lockout_session_expiry_and_recovery`, `test_dual_control_blocks_self_approval_and_expiry`).
- Backend modules are implemented and tested; dedicated UI controls in the frozen 22-module desktop sidebar remain planned for a post-freeze release.
