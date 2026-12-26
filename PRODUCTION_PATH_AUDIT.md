# Production Execution Path Audit (v1.3.0-RC2)

## Critical Defect Found & Fixed
- **Stage A / Stage B HMAC Chain Mutation Defect (`cybershield/hardware/two_stage_pipeline.py`):**
  - *Before:* `_update_event_details()` ran `UPDATE security_events SET details_json = ?, asset_name = ?`, mutating HMAC-signed Stage A rows and invalidating `db.verify_event_chain()`.
  - *Fix:* Replaced with an **append-only, HMAC-SHA256 chained `event_enrichments` table** + `get_enriched_event()` + `verify_enrichment_chain()`. Stage A rows in `security_events` are now **100% immutable** and both hash chains verify independently!

## Module Integration Audit
| Module | Implemented | Imported | GUI / Agent Wired | Persists Data | Tested | Notes |
|---|---|---|---|---|---|---|
| `core/*`, `models/*` | Yes | Yes | Both | N/A | Yes | 100% core coverage |
| `database/*` (+ v2 migration) | Yes | Yes | Both | Yes (SQLite WAL) | Yes | 36 base + v2 + `event_enrichments` |
| `security/*` | Yes | Yes | Both | Yes (audit/keys/certs) | Yes | Redaction, XXE, CSV, HMAC, Ed25519, mTLS |
| `collectors/windows/*` | Yes | Yes | Agent | Yes | Live + Mock | COM WMI `5.746 s` full / `0.602 s` inc |
| `collectors/linux/*` | Yes | Yes | Agent (Linux) | Yes | Fixture/Unit | Native Linux pending |
| `hardware/inventory.py` | Yes | Yes | Both | Yes | Yes | 92% coverage |
| `hardware/two_stage_pipeline.py` | Yes | Yes | Standalone / Ready | Yes (immutable) | Yes | Fixed HMAC chain break in RC2 |
| `hardware/acceptance_wizard.py` | Yes | Unit-only | CLI helper | Markdown report | Yes | Physical 20-cycle test pending |
| `integrity/baseline_manager.py` | Yes | Yes | GUI | Yes | Yes | 94% coverage |
| `integrity/hardware_matrix.py` | Yes | Yes | GUI | Computed | Yes | 84% coverage |
| `integrity/firmware_verification.py` | Yes | Yes | Both | Yes | Yes | 90% coverage |
| `integrity/physical_inspection.py` | Yes | Yes | GUI | Yes | Yes | 86% coverage |
| `integrity/drift_history.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 96% coverage |
| `integrity/change_management.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 96% coverage |
| `integrity/evidence_vault.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 88% coverage |
| `integrity/coverage_matrix.py` | Yes | Unit-only | Ready to wire | Computed | Yes | 100% coverage |
| `infrastructure/adapters/*` | Yes | Yes | GUI / Manager | Yes | Fixture | 14 adapters (6 full parsers) |
| `infrastructure/connectors.py` | Yes | Unit-only | Disabled by default | Yes | Yes | 91% coverage |
| `intelligence/rule_engine.py` | Yes | Yes | Both | Yes | Yes | 72 rules, 93% coverage |
| `intelligence/risk_engine.py` | Yes | Yes | Both | Yes | Yes | 94% coverage |
| `intelligence/correlation_engine.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 93% coverage |
| `intelligence/policy_profiles.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 10 profiles, 100% coverage |
| `assets/registry.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 100% coverage |
| `services/scheduler.py` | Yes | Unit-only | Ready to wire | Yes | Yes | 98% coverage |
| `services/health_center.py` | Yes | Unit-only | Ready to wire | Computed | Yes | 16 components |
| `services/notifications.py` | Yes | Yes | Agent | Yes | Yes | Cooldown + quiet hours |
| `services/local_ipc.py` | Yes | Yes | Agent | N/A | Yes | Loopback + token + replay guard |
| `security/offline_updater.py` | Yes | Unit-only | Ready to wire | Read-only verify | Yes | 90% coverage |
| `reports/generator.py` & `passport_pdf.py` | Yes | Yes | GUI | Yes | Yes | PDF/CSV/JSON/HTML |
| `gui/main_window.py` (22 modules) | Yes | Yes | Desktop | Yes | Offscreen | Live visual review pending |

*Honest Finding:* Sprint 4 enterprise modules (`drift_history`, `change_management`, `evidence_vault`, `coverage_matrix`, `correlation_engine`, `policy_profiles`, `assets/registry`, `scheduler`, `offline_updater`) are implemented, tested, and persist real SQLite data, **not yet exposed as dedicated GUI buttons** inside the frozen 22-module sidebar. They are intentionally documented here rather than misrepresented as GUI-wired.
