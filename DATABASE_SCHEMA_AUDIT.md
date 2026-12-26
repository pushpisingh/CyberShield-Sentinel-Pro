# Database Schema & Migration Audit — v1.4.0-SECURITY-RC2

## Reconciliation of Sprint 9 Table Count
Sprint 9 reported `53` SQLite tables in the compiled GUI smoke test. Exact audit against `sqlite_master` resolves the apparent discrepancy:

- **`v1` (`SCHEMA_SQL`):** `36` user tables
- **`v2` (`v2_sprint2.py`):** `+3` user tables (`notification_history`, `infrastructure_connectors`, `hardware_trust_assessments`) → **`39`**
- **`v3` (`v3_sprint9.py`):** `+8` user tables (`admin_accounts`, `admin_sessions`, `totp_used_codes`, `security_settings_state`, `signed_policy_history`, `evidence_checkpoints`, `backup_history`, `dual_control_requests`) → **`47` raw migration tables**
- **Enterprise runtime tables (`SecurityRuntime` constructors):** `+5` user tables (`change_requests`, `enterprise_assets`, `policy_assignments`, `policy_profiles`, `scheduled_runs`) → **`52` user tables**
- **`sqlite_sequence` (SQLite internal autoincrement table):** `+1` → **`53` total entries in `sqlite_master`**

## `dual_control_requests` Status
- On fresh/`v1`/`v2` databases without Sprint 8 tables: **created fresh** by `v3_sprint9.py` with `payload_sha256`, `execution_result`, and `executed_at`.
- On Sprint 8 databases that already contained `dual_control_requests`: **upgraded idempotently** via `_ensure_column()` (`ALTER TABLE ADD COLUMN`), preserving all existing rows.

## Verified Migration Paths
| Path | Result | Records Preserved |
|---|---|---|
| Fresh install → `v3` | `PASS` (`47` raw user tables, `version=3`) | N/A |
| `v1` → `v3` | `PASS` (`version=3`, idempotent re-run `version=3`) | `endpoints=1`, `hardware_devices=1` |
| Sprint 8 `v2` + legacy `dual_control_requests` → `v3` | `PASS` (`version=3`, all 3 new columns added) | `dual_control_requests=1` |
| Automated regression test | `PASS` (`test_schema_v1_to_v3_and_sprint8_dual_control_upgrade`) | Verified |

## Full User Table Inventory (`52` tables)
`admin_accounts`, `admin_sessions`, `administrative_audit`, `agent_enrollment`, `agent_health`, `application_settings`, `backup_history`, `baseline_versions`, `change_requests`, `configuration_differences`, `configuration_snapshots`, `database_migrations`, `device_approvals`, `device_identifiers`, `device_interfaces`, `device_sessions`, `dual_control_requests`, `endpoint_groups`, `endpoints`, `enterprise_assets`, `evidence_checkpoints`, `firmware_evidence`, `firmware_inventory`, `firmware_reference_files`, `hardware_components`, `hardware_devices`, `hardware_observations`, `hardware_trust_assessments`, `infrastructure_configurations`, `infrastructure_connectors`, `inspection_evidence`, `investigation_cases`, `maintenance_windows`, `managed_infrastructure`, `network_assets`, `network_observations`, `notification_history`, `physical_inspections`, `policy_assignments`, `policy_profiles`, `report_history`, `risk_assessments`, `scheduled_runs`, `security_alerts`, `security_events`, `security_rules`, `security_settings_state`, `signed_policy_history`, `synchronization_queue`, `totp_used_codes`, `trusted_baselines`, `verification_results`.
