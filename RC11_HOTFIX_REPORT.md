# CyberShield Sentinel Pro — RC11 Critical Windows USB Detection Hotfix Report

**Organization:** Centorion Consultancies  
**Release:** `1.4.0-SECURITY-RC11` (from `1.4.0-SECURITY-RC10`)  
**Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC10_before_rc11.zip` (`290` files, `516,508` bytes, SHA-256 `81cba642151520ad58347e2b932d0165071bc9d639d74d50174aba7b0b1b9844`)  
**Host:** `DESKTOP-ARR0LSB` (Lenovo IdeaPad G50-70 class `20351`, Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64, Python `3.14.11`)  
**Status:** `READY_FOR_SINGLE_CYCLE_PHYSICAL_WINDOWS_RETEST` (`G2` remains `HARDWARE_VALIDATION_PENDING` until the operator runs the real USB cycle)

---

## 1. Root Causes Identified from the RC10 Physical Test Failure

During the operator's real Windows 10 USB flash drive test on RC10 (8–10 insert/remove cycles), Live Monitoring and Inventory observed `VendorCo ProductCode USB Device (usb_storage)`, yet Acceptance reported `0/20`, `INCOMPLETE`, and `Last Rejection = CATEGORY_UNKNOWN`:

1. **Incomplete `WM_DEVICECHANGE` parsing (`windows/device_listener.py`):** `translate_wm_devicechange()` discarded `dbcc_classguid` and passed raw `\\?\...` paths directly as `device_name` without extracting `USBSTOR` enumerator, `Ven_`, `Prod_`, `Rev_`, serial hint, or storage bus.
2. **Missing Windows `USBSTOR` recognition (`event_origin.py`):** `resolve_acceptance_category()` checked `"usb#" in inst` but missed `"usbstor#"` disk interface paths (`{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}`), returning `None` when cache metadata had not yet arrived.
3. **Generic bus-change interference (`agent.py`, `acceptance_wizard.py`):** `DBT_DEVNODES_CHANGED` (`action="change"`) was forwarded straight into `AcceptanceWizardController`, overwriting rejection reasons and status.
4. **Synchronous premature rejection (`agent.py`, `acceptance_wizard.py`):** Bare `USB#VID_...#{A5DCBF10-...}` arrivals received before Stage B enrichment or child `USBSTOR` notifications were immediately rejected as `CATEGORY_UNKNOWN` instead of waiting for bounded independent evidence.
5. **Missing parent/child correlation & WMI fallback (`device_cache.py`, `two_stage_pipeline.py`, `agent.py`):** `DeviceCache` had no serial index to link parent `USB` and child `USBSTOR` interfaces, and Stage B did not perform targeted read-only Windows PnP/WMI lookup on cache misses.
6. **Stale UX indicators (`main_window.py`):** `lbl_live_mode` stayed stuck on `"Mode: checking..."` outside `_refresh_health()`, and `AcceptanceControlDialog` had no auto-refresh timer.

---

## 2. Targeted Fixes Implemented

- **`cybershield/collectors/windows/device_listener.py`:** Added `parse_windows_device_interface(dev_name, class_guid=None)`, `_format_win_guid()`, and `_extract_device_interface_info()` preserving full native device paths (`raw_path_length`, `enumerator`, `interface_guid`, `vid`/`pid`, `device_type`, `vendor`/`product`/`revision`, `serial_hint`, `parent_serial_hint`, `storage_bus`, `is_optical`). `DBT_DEVNODES_CHANGED` is flagged `generic_bus_change: True`.
- **`cybershield/hardware/event_origin.py`:** Updated `resolve_acceptance_category()` to classify Windows `USBSTOR#Disk` / disk interface GUID paths while continuing to exclude `USBSTOR#CdRom` / optical drives, non-USB `SCSI`/`NVMe`/`SATA` disks, partitions, child interfaces, and bare unresolved `USB#` paths.
- **`cybershield/hardware/device_cache.py`:** Added `_by_serial` index and `get_by_serial(serial_hint)` (stripping `USBSTOR` `&0` LUN suffix; ignoring short/placeholder serials).
- **`cybershield/hardware/two_stage_pipeline.py`:** Added optional `on_enriched` callback invoked after Stage B persists its immutable HMAC-chained enrichment record.
- **`cybershield/hardware/acceptance_wizard.py`:** Added bounded async classification states (`CLASSIFICATION_PENDING`, `CLASSIFICATION_RESOLVED`, `CLASSIFICATION_TIMEOUT`, `CLASSIFICATION_UNAVAILABLE`), `defer_pending_arrival()`, `has_pending_classification()`, `resolve_pending_arrival()`, `expire_pending_classification()`, and richer status fields (`last_detected_device_name`, `last_observed_category`, `last_classification_source`, `last_connection_status`, `last_native_notification_at`, `pending_enrichment_count`). `action == "change"` is rejected with `generic_bus_change_ignored` without overwriting `last_rejection_reason` or `awaiting_action`. Direct calls with `category=None` still return `CATEGORY_UNKNOWN`.
- **`cybershield/services/agent.py`:** Wired `on_enriched=self._on_stage_b_enriched`; filtered `action == "change"` / `generic_bus_change` out of `acceptance_controller`; added `USBSTOR` child-to-parent correlation, removal-before-enrichment expiry (`CLASSIFICATION_UNAVAILABLE`), `CLASSIFICATION_PENDING` deferral for bare registered USB arrivals, post-`run_once()` cache re-evaluation, privacy-preserving JSONL diagnostics (`<data_dir>/logs/acceptance_diagnostics.jsonl` hashing `device_key` to 12 hex chars and never logging raw serials/secrets), and targeted read-only Stage B Windows PnP/WMI lookup. **Verification fix:** Scoped COM proxy variables inside `_exec_wmi_query()` + `gc.collect()` before `CoUninitialize()` to eliminate pywin32 `IUnknown` release errors, skipped WMI when `enable_native_listener=False` (keeping isolated unit tests deterministic) or when `USBSTOR` disk metadata is already parsed, and cached `_diag_dir_ready`.
- **`cybershield/gui/main_window.py`:** Added `_update_live_mode_label()` wired into `refresh_all()`, `refresh_current_page()`, and `_refresh_events_into_live()`, and added a non-blocking `QTimer(750 ms)` auto-refresh to `AcceptanceControlDialog` (stopped cleanly on `dlg.finished`).
- **New regression suite:** Added `tests/test_rc11_windows_usb_hotfix.py` (4 tests covering `USBSTOR` parsing/full path/negative controls, `USBSTOR` arrival before inventory scan + `DBT_DEVNODES_CHANGED` filtering + repeated reconnects + diagnostic log privacy, parent `USB` deferral → child `USBSTOR` correlation + removal-before-enrichment expiry, and `lbl_live_mode` fix).

---

## 3. Before vs After Verification

| Check | RC10 Baseline | RC11 Verified Result |
|---|---|---|
| Immutable `independent_rc9/adapted` | `30 / 30` | **`30 / 30` OK** (`18.504 s`, `0` ResourceWarnings) |
| Immutable `test_rc8_followup.py` | `5 / 5` | **`5 / 5` OK** (`2.952 s`, `0` ResourceWarnings) |
| Immutable `test_rc9_followup.py` | `5 / 5` | **`5 / 5` OK** (`4.032 s`, `0` ResourceWarnings) |
| Single-pass `pytest tests` | `160 passed / 0 failed` | **`164 passed / 0 failed / 0 skipped / 0 warnings`** (`237.97 s`) |
| Total code coverage | `84.06%` | **`83.10%`** (`9,633` statements, `1,628` missed) |
| Benchmark (`1,000` obs) | `27.8 obs/sec` (loaded) | **`59.2 obs/sec`** (`16.9 s`, `35.06 MB` RSS, `1,000` events, `500/500` closed, `64` alerts, `0` drops, both HMAC chains OK) |
| Compiled GUI smoke (Unicode path) | `4.6 s` / `97.58 MB` / `54` tables | **`0.91 s` / `97.34 MB` / `54` tables** (`6.39 MB` EXE) |
| Compiled Agent smoke (Unicode path) | `45.18 MB` RSS / `1.23%` CPU / restart OK | **`45.05 MB` avg RSS / `2.09%` avg CPU / `same_run_id=true`** (`3.07 MB` EXE) |
| Compiled Console smoke (Unicode path) | `46.29 MB` RSS / TLS `18452` | **`46.70 MB` RSS / TLS `18453` open** (`3.86 MB` EXE) |
| Launcher `-DryRun` | Exit `0` | **Exit `0`** (`v1.4.0-SECURITY-RC11`, dynamic version) |

---

## 4. Key Module Coverage (`final_cov.json`)

- `cybershield/hardware/identity.py`: `95.8%` (`48` stmts)
- `cybershield/hardware/session_manager.py`: `94.7%` (`94` stmts)
- `cybershield/hardware/event_origin.py`: `93.7%` (`111` stmts)
- `cybershield/hardware/device_cache.py`: `93.3%` (`90` stmts)
- `cybershield/hardware/inventory.py`: `88.9%` (`162` stmts)
- `cybershield/hardware/two_stage_pipeline.py`: `88.9%` (`234` stmts)
- `cybershield/hardware/acceptance_wizard.py`: `83.5%` (`577` stmts)
- `cybershield/services/agent.py`: `73.9%` (`510` stmts)
- `cybershield/gui/main_window.py`: `68.8%` (`1,304` stmts)
- `cybershield/collectors/windows/device_listener.py`: `48.5%` (`274` stmts)
- `cybershield/collectors/linux/device_listener.py`: `45.6%` (`103` stmts)

---

## 5. Honest Remaining Release Gates

- **`G2` Physical USB 20-cycle Acceptance:** **`HARDWARE_VALIDATION_PENDING`** — No physical test results are fabricated. Next step is **1 single physical USB flash drive insert/remove cycle** on the Lenovo G50-70 confirming `WAITING_FOR_INSERTION` → (`CLASSIFICATION_PENDING` if parent arrives first) → `WAITING_FOR_REMOVAL` → **`Verified Count 1/20`** → `WAITING_FOR_INSERTION`, before running the remaining 19 cycles.
- **Authenticode/GPG signing, live SQLCipher, TPM `LEVEL_A`, Windows Service logout/reboot, 1M-event DB benchmark / long endurance, native Linux host, installer compilers (`ISCC`/`makensis`/`dpkg-deb`):** Unchanged; see `KNOWN_LIMITATIONS.md`.
