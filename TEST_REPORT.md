# CyberShield Sentinel Pro — Test Report (v1.1.0 / Sprint 2)

**Date:** 2026-12-23  
**Platform:** Windows 10 Enterprise LTSC 2021 (`10.0.19044`), Python `3.14.11`, `PySide6-Essentials 6.12.1`, `pytest 9.2.0`

## Regression Baseline (Before Sprint 2 Changes)
- **Result:** `13 passed / 0 failed` in `9.89 s`
- **Source Checkpoint:** `.checkpoints/v1.0.0_source_backup.zip`

## Sprint 2 Final Automated Run
- **Result:** **`24 passed / 0 failed` in `42.27 s`**
- **Total Coverage:** **`79%`** across `5,177` statements (`29` files at `100%` coverage)

### Defects Caught & Fixed During Sprint 2 Verification
1. **`OpenWrtAdapter.detect()` false-positive match on FortiGate configs** (`config system global`). Fixed in `cybershield/infrastructure/adapters/vendors.py` by requiring UCI syntax (`option`/`list` or `wifi-iface`/`package`).
2. **XML XXE/entity-expansion exposure** in generic XML config import. Added `DOCTYPE`/`ENTITY` rejection guard to both `adapters/base.py` and `configuration_importer.py`.
3. **CSV formula injection risk** in exported CSV reports. Neutralized leading `=`, `+`, `-`, `@`, `\t`, `\r` characters with `'`.
4. **IPC replay exposure.** Added timestamp freshness (±60s) and nonce replay tracking to `LocalIPCServer` / `send_ipc_command`.

### Critical Module Coverage Summary
| Module | Coverage |
|---|---|
| `network/inventory.py` | 97% |
| `models/schemas.py` | 96% |
| `security/audit.py` | 95% |
| `database/retention.py` | 95% |
| `gui/dialogs/device_detail_dialog.py` | 95% |
| `intelligence/risk_engine.py` | 94% |
| `collectors/base.py` | 94% |
| `reports/generator.py` | 93% |
| `hardware/inventory.py` | 92% |
| `integrity/baseline_manager.py` | 92% |
| `intelligence/rule_engine.py` | 92% |
| `integrity/firmware_verification.py` | 90% |
| `database/backup.py` | 90% |
| `collectors/linux/collector.py` | 90% |
| `security/secrets.py` | 88% |
| `services/local_ipc.py` | 88% |
| `hardware/event_dispatcher.py` | 87% |
| `integrity/physical_inspection.py` | 86% |
| `hardware/device_cache.py` | 85% |
| `collectors/windows/collector.py` | 84% |
| `gui/main_window.py` | 76% (interactive dialog click flows still to expand) |

### Honest Gap vs Coverage Targets
Overall coverage rose from **75% → 79%** (short of the 85% stretch target). Remaining uncovered lines are primarily:
- Native Linux `pyudev` loop (requires Linux host)
- `windows_service.py` SCM execution (requires installed service)
- `windows/event_log.py` (requires elevated Event Log session)
- Interactive Qt dialog click handlers inside `main_window.py`

## Live Hardware Tests Executed (Windows 10 — `DESKTOP-ARR0LSB`)
- Headless Windows `WM_DEVICECHANGE` + `WM_POWERBROADCAST` listener: **Started & stopped cleanly** (`WIN_LISTENER_STARTED=True`, `STATUS=running`, `ERR=None`, `STOPPED=stopped`).
- Full read-only Windows hardware + neighbor scan: **`14.42 s`**, **`23.2 MB` RSS**, **`43` devices across `21` categories**, **`2` neighbor entries**, honest unavailable flags for `secure_boot` and `tpm`.
