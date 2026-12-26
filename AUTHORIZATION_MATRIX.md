# Authorization Enforcement Matrix — v1.4.0-SECURITY-RC2

Verified end-to-end against `SecurityRuntime.authorize()` (`tests/test_sprint10_validation.py::test_authorization_matrix_enforces_backend_roles`), covering all 5 RBAC roles and 15 sensitive operations. Backend enforcement applies whenever at least one account exists in `admin_accounts`.

| # | Permission / Operation | System Admin | Security Admin | Security Analyst | Read-Only Auditor | Maintenance Op | Backend Enforced |
|---|---|---|---|---|---|---|---|
| 1 | `approve_baselines` | Allow | Allow | Deny | Deny | Deny | Yes (`MainWindow`, `SecurityRuntime`) |
| 2 | `approve_devices` | Allow | Allow | Deny | Deny | Deny | Yes |
| 3 | `sign_policies` | Allow | Allow | Deny | Deny | Deny | Yes (`Command Center`) |
| 4 | `manage_backups` | Allow | Allow | Deny | Deny | Deny | Yes (`Command Center`, `Agent IPC`) |
| 5 | `manage_certificates` | Allow | Allow | Deny | Deny | Deny | Yes (`Command Center`) |
| 6 | `manage_endpoints` | Allow | Allow | Deny | Deny | Deny | Yes (`MainWindow`, `Command Center`) |
| 7 | `manage_updates` | Allow | Allow | Deny | Deny | Deny | Yes (`Command Center`) |
| 8 | `manage_assets` | Allow | Allow | Deny | Deny | Deny | Yes (`Enterprise Panel`) |
| 9 | `manage_maintenance` | Allow | Allow | Deny | Deny | Allow | Yes (`Enterprise Panel`) |
| 10 | `export_reports` | Allow | Allow | Allow | Deny | Deny | Yes |
| 11 | `manage_investigations` | Allow | Allow | Allow | Deny | Deny | Yes (`Command Center`) |
| 12 | `view_audit` | Allow | Allow | Deny | Allow | Deny | Yes (`Agent IPC`, `Command Center`) |
| 13 | `view_sensitive_ids` | Allow | Allow | Allow | Deny | Deny | Yes |
| 14 | `dual_approve` | Allow | Allow | Deny | Deny | Deny | Yes (`Command Center`) |
| 15 | `request_change` | Allow | Deny | Deny | Deny | Allow | Yes (`Command Center`) |

## Audit & Integrity Guarantees
- Unauthorized calls raise `PermissionError` without mutating state and record `authorization_denied` in the HMAC-chained `administrative_audit` table.
- Optional dual control (`dual_control.py`) blocks self-approval (`requester == approver`), expiration, and post-approval parameter mutation (`payload_sha256`).
