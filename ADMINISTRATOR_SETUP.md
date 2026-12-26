# Administrator Setup & Access Control — v1.4.0-SECURITY-RC1

## First-Run Security Setup Wizard (12 Steps)
Accessible from the topbar **Security Setup** button (`FirstRunSecurityWizard`):
1. Select deployment mode (`standalone`, `portable_audit`, `managed_endpoint`, `central_console`).
2. Create initial administrator account (minimum 8-character password; zero default/universal passwords).
3. Configure organization name and endpoint identifier.
4. Optional offline RFC 6238 TOTP MFA enrollment & optional dual-control approval toggle.
5. Review active OS key protection level and DPAPI owner identity.
6. Configure backup directory.
7. Select initial security policy profile (from 10 built-in profiles).
8. Review read-only monitoring capabilities and honest platform limits.
9. Configure optional central management enrollment (disabled by default).
10. Inspect initial hardware inventory count.
11. Review reminder that observed hardware is **never** automatically trusted as a baseline.
12. Confirm setup and persist `setup_completed = true` in `security_settings_state`.

## Persistent RBAC (`admin_accounts` + `admin_sessions`)
Roles enforced by `SecurityRuntime.authorize()` on GUI actions, agent IPC commands, and management endpoints:
- `System Administrator` (`*`)
- `Security Administrator` (`approve_baselines`, `approve_devices`, `edit_policies`, `sign_policies`, `manage_backups`, `manage_endpoints`, `dual_approve`, `manage_certificates`, `manage_updates`, `manage_assets`, `manage_maintenance`, `view_audit`, `export_reports`, `view_sensitive_ids`)
- `Security Analyst` (`acknowledge_alerts`, `manage_investigations`, `record_inspections`, `import_configs`, `import_firmware_refs`, `export_reports`, `view_sensitive_ids`)
- `Read-Only Auditor` (`view_dashboard`, `view_inventory`, `view_audit`, `view_reports`)
- `Maintenance Operator` (`record_inspections`, `request_change`, `manage_maintenance`)

## Bootstrap vs Enforced Mode
- Before any account exists in `admin_accounts`, local single-admin bootstrap mode remains usable so existing databases migrate cleanly without forced reset.
- As soon as at least one account exists, **every** guarded backend action requires an active authenticated session with the required permission.
- Locking or logging out the desktop UI does **not** stop the background monitoring agent.
