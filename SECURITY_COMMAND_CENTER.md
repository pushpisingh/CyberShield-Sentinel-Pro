# Security Command Center — v1.4.0-SECURITY-RC1

The Security Command Center is hosted as a 12-tab `SecurityCommandCenterWidget` inside **Module 20 (`20 System Health`)**, preserving all 22 existing sidebar modules with zero extra navigation items.

| # | Tab | Backend Module | Runtime Capabilities |
|---|---|---|---|
| 1 | Security Overview | `self_diagnostics.py` / `runtime.py` | 20 live security checks (`current_protection`, `required_protection`, `evidence_source`, `last_check`, `last_failure`, `suggested_action`) |
| 2 | Application Integrity | `app_integrity.py` | On-demand manifest verification, modified/missing file report, development vs production trust tier |
| 3 | Key Protection | `key_manager.py` | 7 purpose-separated keys, protection levels A–D, OS owner identity, version & archive count, approved rotation |
| 4 | Authentication | `admin_auth.py` | Account creation, RBAC roles, MFA enrollment/replacement, lockout status, session logout/lock |
| 5 | Admin Approval | `dual_control.py` | Submit/approve/reject dual-control requests with self-approval blocking & parameter-hash binding |
| 6 | Policy Authenticity | `policy_signing.py` / `policy_profiles.py` | Import Ed25519-signed policy JSON, assign org profile, view activation/rejection history |
| 7 | Evidence Integrity | `checkpoints.py` | Create local or external-media signed checkpoints, verify continuity, detect rollback |
| 8 | Database Protection | `runtime.py` (`detect_db_confidentiality`) | Honest live SQLite WAL vs SQLCipher availability status + AES-256-GCM backup note |
| 9 | Backup & Recovery | `encrypted_backup.py` | Create AES-256-GCM/plain backup, isolated restore verification, restore to folder, Recovery Readiness badge |
| 10 | Certificates | `certificate_manager.py` / `enrollment.py` | Issue, renew, and revoke endpoint ECDSA mTLS certificates |
| 11 | Update Verification | `offline_updater.py` | Verify offline `.zip` update packages (Ed25519, SHA-256, downgrade, traversal) |
| 12 | Security History | `audit.py` | Filterable `administrative_audit` log + escalate row to `investigation_cases` |

## Honesty Rules
- Unconfigured controls report `NOT_CONFIGURED` or `UNAVAILABLE` — never `VERIFIED`.
- Unsigned development builds never display publisher authentication.
- `Recovery Readiness` displays `NOT_VERIFIED` until an isolated restore verification succeeds.
