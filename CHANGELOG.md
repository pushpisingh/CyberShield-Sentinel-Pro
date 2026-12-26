# CyberShield Sentinel Pro — Changelog

## [1.4.0-SECURITY-RC18] - 2026-12-25 (Open Alerts Filter & 2s Live UI Refresh)
### Improved
- **`13 Security Alerts` filter (`main_window.py`):** Defaults to **`Open Alerts Only`** so clicking `Open Alerts: 2` shows strictly those 2 alerts. Includes **`Acknowledged`**, **`Resolved / History`**, and **`All Alerts`** plus live counts (`open • ack • resolved`).
- **2-second Live UI Refresh:** Dashboard & Live Monitoring now refresh from local SQLite every **`2` seconds** (zero WMI scan overhead, and never resets ticked checkboxes on Alerts or Device Approvals).

## [1.4.0-SECURITY-RC17] - 2026-12-25 (Multi-Select Checkboxes, Bulk Actions & SYS002 Dedup)
### Added & Fixed
- **Interactive Checkboxes & Bulk Actions (`main_window.py`):** Added column-0 tick boxes (`✓`), **`Select All`**, **`Clear`**, and `Ctrl`/`Shift` multi-select on **`13 Security Alerts`** (**`Acknowledge Selected`**, **`Resolve Selected`**, **`Resolve All Low/Info`**) and **`15 Device Approvals`** (**`Approve Selected`**, **`Restrict Selected`**, **`Mark Unreviewed`**). Also fixed search-filtered row-ID alignment in `_refresh_alerts()`.
- **`SYS002` Deduplication (`rule_engine.py`):** Persistent missing-source gaps (`tpm`, `secure_boot`) now keep **one** open alert per endpoint/source instead of repeating hourly.

## [1.4.0-SECURITY-RC16] - 2026-12-25 (Interactive 3D-Style Orbital Relationship Map)
### Improved
- **3D Orbital Graph View (`relationship_map.py`):** Replaced flat 2D dot circle with a pure-QPainter pseudo-3D perspective graph featuring shaded glowing 3D spheres, perspective floor grid, soft drop shadows, orbital hub rings (`USB Hub`, `LAN / Network`, `Bluetooth`, `Internal PC`), `Left-drag` 3D orbit, `Right-drag/Shift+drag` pan, `Scroll` zoom, hover tooltip card, click-to-inspect bar, **`Physical Only`**, **`Auto-Rotate`**, **`2D Top`**, and **`Reset 3D`**.
- **Network Inventory Layout (`main_window.py`):** Added draggable `QSplitter` to expand the 3D map, included ARP-table LAN neighbors inside the map, and clarified in the subtitle that LAN neighbors come from the Windows ARP table.

## [1.4.0-SECURITY-RC15] - 2026-12-25 (Disconnect Reconciliation & UI Polish)
### Fixed
- **Absent-USB Disconnect Reconciliation (`inventory.py`):** Missing optional `tpm` / `secure_boot` / `chassis_intrusion` no longer block disconnect reconciliation for USB/Bluetooth/disk hardware (while real PnP collector failures still protect existing devices from false disconnects).
- **Real-Time Legacy Sibling Disconnect (`agent.py`):** Native unplug now also marks legacy duplicate WMI/raw rows sharing the same canonical stem or reliable USB serial as `connected=0` immediately.
- **UI Polish (`main_window.py`):** Fixed squeezed `Serial` (`eria`) and truncated `Hardware ...` columns across `01`/`03`/`04`/`15`, hid disconnected ghost rows from `External Plugged-in USB Only`, added `Physical Devices Only` / `Expert` filter on `15 Device Approvals`, added friendly baseline/firmware event labels, and added right-click **Approve / Restrict / Mark Unreviewed** menu on `03 Hardware Inventory` and `04 USB Security`.

### Verified
- Immutable `independent_rc9/`: `adapted` `30 / 30`, `test_rc8_followup.py` `5 / 5`, `test_rc9_followup.py` `5 / 5`.
- Single-pass `pytest tests`: `176 passed / 0 failed / 0 skipped / 0 warnings` (`82.53%` coverage across `10,398` statements).

## [1.4.0-SECURITY-RC14] - 2026-12-25 (Compact 1366×768 Dashboard & Readable Live Security Activity)
### Improved
- **Compact KPI Cards & Charts (`common.py`, `main_window.py`):** Shrunk KPI cards to `58 px` height with concise single-line subtitles and compact charts to `132 px` height with short clipped labels (`Bluetooth`, `PCIe / Chipset`, `Network`, `USB Composite`, `USB Hub`, `RAM`, `Graphics`, `Audio`).
- **Readable Live Security Activity:** Expanded table height at `1366×768` from `~1 row` to **`259 px` (~9–10 full visible rows)** with smart column widths, friendly Event Type & Summary labels, double-click Event Details popup, and a default-ON **`Hide bus-change noise`** toggle.
- **Sidebar polish:** Disabled stray horizontal scrollbar on `nav_list`.

## [1.4.0-SECURITY-RC13] - 2026-12-25 (Accurate Device Counting, Labeling & Interactive UX)
### Fixed & Improved
- **Classification & Physical Counting (`classification.py`):** Separated `external_usb` from `internal_usb`, `child_interface`, `duplicate_path`, and `internal_system` (real laptop DB: `Connected USB` `25` → **`2`**, `Hardware Devices` `76` → **`53`** physical connected with transparent breakdown subtitles).
- **Label Accuracy (`windows/collector.py`, `agent.py`, `identity.py`):** Fixed `ACPI`/PS2 keyboards (`internal_keyboard`), Synaptics touchpads (`internal_touchpad`), HID nodes (`hid_interface`), friendly display names for raw `\\?\...` paths, and stem-normalized dedup against WMI rows. Added safe `Clean Misclassified Labels` action (`normalize_existing_device_labels()`) preserving all events/sessions/HMAC chains.
- **Interactive Dashboard & Views (`common.py`, `main_window.py`):** Made all 12 KPI cards clickable with hover cursor, subtitles, and detailed tooltips; friendly physical category chart labels; `Physical Devices Only (Recommended)` / `Expert` view toggles and `Role` / `Why Listed` columns on Hardware Inventory and USB Security.

### Verified
- Immutable `independent_rc9/`: `adapted` `30 / 30`, `test_rc8_followup.py` `5 / 5`, `test_rc9_followup.py` `5 / 5` (`0` ResourceWarnings).
- Pytest: `172/173` full sweep + `4/4` `tests/test_rc13_classification_and_ux.py` (`82.59%` coverage, `10,255` stmts).
- Compiled RC13 smoke (Unicode path): GUI `6.41 MB` / `3.26 s` / `97.92 MB` / `54` tables, Agent `3.09 MB` / `41.99 MB` / IPC OK, Console `3.87 MB` / `46.18 MB` / TLS `18455` open.

## [1.4.0-SECURITY-RC12] - 2026-12-25 (Forensic Windows USB Lifecycle & Wizard Release)
### Fixed
- **Root Cause (Parent `USB#` + Child `USBSTOR#` + `DBT_DEVTYP_VOLUME`):** Grouped related Windows `USB#` and `USBSTOR#` interfaces sharing a reliable serial (`is_reliable_usb_serial()`) into one canonical physical connection lifecycle in `agent.py`, eliminating duplicate sessions, `unexpected_action_for_state`, `DEVICE_MISMATCH` on child-first removal, and category loss on parent removal.
- **Volume & Empty Broadcast Classification (`device_listener.py`):** Distinguished `DBT_DEVTYP_VOLUME` (`volume_event: True`, drive letters preserved) and dropped untyped empty broadcasts so trailing logical mount events never overwrite `last_rejection_reason` with `CATEGORY_UNKNOWN`.
- **Rejected Removal Isolation & Progress Persistence (`acceptance_wizard.py`):** Moved `cycle_events.append()` after pre-checks (routing rejected removals to `rejected_events`), eliminating `expected_2_events_got_3`; persisted all classification/display fields, `last_accepted_event`, `last_rejected_event`, `failed_cycles`, and `rejected_events`; upgraded `restart_failed_cycle()` and added `operator_instruction()`.
- **Normalized Stem Cache (`identity.py`, `device_cache.py`):** Added `canonical_device_path_stem()` and `_by_stem` indexing so `\\?\USBSTOR#...#{GUID}` matches WMI `USBSTOR\...`.
- **Responsive Wizard UI & IPC (`main_window.py`, `agent_main.py`):** Resizable `780×620` wizard with instruction banner, large progress bar + separate `Verified`/`Pending`/`Failed` counts, friendly device name, expandable copyable details, separate Last Accepted/Rejected events, and **Retry Failed Cycle** (`acceptance_retry`).
- **New Replay Suite:** Added `tests/test_rc12_real_usb_replay.py` (5 tests replaying sanitized real Windows 10 sequences).

### Verified
- Immutable `independent_rc9/`: `adapted` `30 / 30`, `test_rc8_followup.py` `5 / 5`, `test_rc9_followup.py` `5 / 5` (`0` ResourceWarnings).
- Single-pass pytest: `169 passed / 0 failed / 0 skipped / 0 warnings` (`82.45%` coverage, `9,951` stmts).
- Benchmark (`1,000` obs): `62.8 obs/sec`, `15.91 s`, `35.11 MB` RSS, `0` drops, both HMAC chains OK.
- Compiled Windows 10 RC12 smoke (Unicode path): GUI `2.9 s` / `97.79 MB` / `54` tables, Agent `45.05 MB` avg RSS / `retry=true` / `same_run_id=true`, Console `46.84 MB` / TLS `18454` open.

## [1.4.0-SECURITY-RC11] - 2026-12-25 (Critical Windows USB Detection Hotfix)
### Fixed
- **Windows `USBSTOR` & Interface Path Parsing:** Added `parse_windows_device_interface()` and `_extract_device_interface_info()` preserving full native device paths, `dbcc_classguid`, `enumerator`, `Ven_`/`Prod_`/`Rev_`, serial hints, and storage bus; updated `resolve_acceptance_category()` to classify `USBSTOR#Disk` / disk interface GUID paths while excluding optical drives and non-USB disks.
- **Async Bounded Classification (`CLASSIFICATION_PENDING`):** Deferred bare registered Windows `USB#` arrivals lacking category metadata yet instead of immediately failing with `CATEGORY_UNKNOWN`; added serial-based `DeviceCache.get_by_serial()`, `on_enriched` Stage B hook, child `USBSTOR` correlation, post-scan cache re-evaluation, and removal-before-enrichment expiry (`CLASSIFICATION_UNAVAILABLE`).
- **Generic `DBT_DEVNODES_CHANGED` Filtering:** Marked generic bus-change notifications with `generic_bus_change: True` and ignored `action == "change"` in `AcceptanceWizardController` so noise events never overwrite rejection reasons or `awaiting_action`.
- **Stage B Windows PnP/WMI & COM Cleanup:** Added targeted read-only WMI lookup (active native-listener mode only, skipped when `USBSTOR` disk metadata is already parsed) with inner proxy scoping and `gc.collect()` before `CoUninitialize()` to eliminate `IUnknown` release exceptions.
- **UX & Diagnostics:** Added `_update_live_mode_label()` (fixes `"Mode: checking..."`), `750 ms` non-blocking auto-refresh in `AcceptanceControlDialog`, and privacy-preserving JSONL diagnostics (`logs/acceptance_diagnostics.jsonl`).

### Verified
- Immutable `independent_rc9/`: `adapted` `30 / 30`, `test_rc8_followup.py` `5 / 5`, `test_rc9_followup.py` `5 / 5` (`0` ResourceWarnings).
- Single-pass pytest: `164 passed / 0 failed / 0 skipped / 0 warnings` (`83.10%` coverage across `9,633` statements).
- Production benchmark (`1,000` obs): `59.2 obs/sec`, `16.9 s`, `35.06 MB` RSS, `0` drops, both HMAC chains OK.
- Compiled Windows 10 RC11 smoke (Unicode path): GUI `0.91 s` / `97.34 MB` / `54` tables, Agent `45.05 MB` avg RSS / `2.09%` avg CPU / `same_run_id=true`, Console `46.70 MB` / TLS `18453` open.

## [1.4.0-SECURITY-RC10] - 2026-12-24 (Sprint 18 — Windows Pilot Candidate)
### Fixed
- **F31 Atomic Link Binding & Rollback:** `update_event_link_run_cycle()` now runs inside `BEGIN IMMEDIATE` verifying exact 2 distinct event IDs, existing rows & ownership conflicts, rolling back both updates on any error. `acceptance_wizard.py` removes exception suppression and re-verifies final persisted binding before awarding credit.
- **F32 Strict Archived Verification:** `verify_linked_records()` defaults to `require_bound_run_cycle=True`, strictly requiring nonblank matching `test_run_uuid` & `cycle_uuid` on both persisted links.
- **F33 DB Verifier Required:** Physical mode rejects `db is None` with `DB_VERIFICATION_REQUIRED`, zero credit, and `automatic_receipt_verified=False`.
- **F34 Non-Exhaustion of Physical Target:** Synthetic, non-physical, and unverified pairs in physical mode award zero credit, keep the run open (`awaiting_action='insert'`), and preserve reason codes so subsequent valid pairs can qualify.

### Verified
- Immutable `independent_rc9/`: `adapted` `30 / 30`, `test_rc8_followup.py` `5 / 5`, `test_rc9_followup.py` `5 / 5`.
- Single-pass pytest: `160 passed / 0 failed / 0 skipped / 0 warnings`.
- Compiled Windows 10 RC10 smoke (Unicode path): GUI `4.6 s` / `97.58 MB` / `54` tables, Agent `45.18 MB` avg RSS / `1.23%` avg CPU / cross-restart recovery OK (`same_run_id=true`), Console `46.29 MB` / TLS `18452` open.

## [1.4.0-SECURITY-RC9] - 2026-12-24 (Sprint 17)
### Fixed
- **F28 Commit-Gated Automatic Credit:** `MonitoringAgent` now passes `db=self.db` to `record_observation()`; removal verifies committed events, closed matching session, ordered `event_session_links`, device, endpoint, run & cycle BEFORE awarding `cycles_completed` or `PHYSICAL_PASS` (`automatic_receipt_verified`). Handles missing links and DB read errors cleanly.
- **F29 Mandatory Run-ID Binding & Migration:** `verify_linked_records()` now requires both `test_run_uuid` values nonblank, identical, and matching an active or archived run; added backward-compatible nullable `test_run_uuid` and `cycle_uuid` columns to `event_session_links` without altering signed `security_events` rows.
- **F30 Optical Drive Classification:** Linux `translate_udev_event()` preserves `ID_CDROM`, `ID_CDROM_DVD`, `ID_CDROM_BD`, `ID_CDROM_MEDIA`, and `ID_DRIVE_OPTICAL`; `resolve_acceptance_category()` excludes optical drives from USB flash drive acceptance while retaining them in inventory/logs.
- Added `WINDOWS_PILOT_CHECKLIST.md` for operator-confirmed 20-cycle `G2` acceptance.

### Verified
- `independent_rc8/adapted`: `30 / 30` | `test_rc8_followup.py`: `5 / 5`.
- Single-pass pytest: `157 passed / 0 failed / 0 skipped / 0 warnings` (`84.13%` raw coverage).
- 5× alternating idle benchmark: RC8 median `43.0 obs/sec` vs RC9 median `37.2 obs/sec` (`0` drops, all HMAC chains OK).
- Compiled Windows 10 RC9 smoke (Unicode path): GUI `3.43 s` / `97.71 MB` / `54` tables, Agent `45.49 MB` avg RSS / cross-restart recovery OK (`same_run_id=true`), Console `46.51 MB` / TLS `18451` open.

## [1.4.0-SECURITY-RC8] - 2026-12-24 (Sprint 16)
### Fixed
- **F24 Block Transport & Partitions:** Linux `translate_udev_event()` now preserves `ID_BUS`, `DEVTYPE`, `ID_TYPE`, flash-media flags, and parent metadata; `resolve_acceptance_category()` rejects partitions, child USB interfaces, and non-USB block devices (`nvme`, `ata`/`sata`, `loop`, `virtio`, unknown bus).
- **F25 Explicit Persistence Evidence:** `AcceptanceWizardController.record_observation()` now defaults `persisted=None`, requiring explicit `persisted=True` on both halves in physical mode while preserving synthetic workflows and displaying automatic receipt vs operator confirmation separately.
- **F26 Event-Session-Device Linkage:** Added backward-compatible `event_session_links` table (zero mutation to signed `security_events` rows; both HMAC chains intact) written atomically in `agent.py` and strictly verified in `verify_linked_records()` (action order, run ID, device UUID, endpoint ID, closed session).
- **F27 Cross-Restart Acceptance Recovery:** Added `_restore_acceptance_controller()` in `agent_main.py` restoring unfinished saved runs under matching `endpoint_id`, validating corrupt JSON / missing run / completed run / `reconcile_with_db()`, preserving exact `test_run_uuid` across agent process replacement.
- **Responsive Two-Row TopBar & Unified Coverage:** Eliminated `1366×768` and `1920×1080` search-box/endpoint-badge overlap (`topbar_min_w` `2636` → `1612 px`; `ov_se/ov_es/ov_sc=False` across dark/light & `100%`/`125%`) and derived collector counts, coverage %, and last scan time from the same `agent_health` sample.

### Verified
- `independent_rc7/adapted`: `26 / 26` | `test_rc7_followup.py`: `4 / 4`.
- Single-pass pytest: `154 passed / 0 failed / 0 skipped / 0 warnings` (`84.10%` raw coverage).
- Compiled Windows 10 RC8 smoke (Unicode path): GUI `4.97 s` / `97.43 MB` / `54` tables, Agent `45.09 MB` avg RSS / cross-restart recovery OK (`same_run_id=true`), Console `46.57 MB` / TLS `18450` open.

## [1.4.0-SECURITY-RC7] - 2026-12-24 (Sprint 15)
### Fixed
- **F17 Atomic Conditional State Transitions:** Replaced unlocked/non-conditional absent-device updates with `BEGIN IMMEDIATE` transactions checking `connected = 1 AND last_observed = ?` and closing only `expected_session_uuid` across `inventory.py`, `session_manager.py`, `agent.py`, and `event_origin.py`. Added `compare_utc_timestamps` / `is_older_timestamp` for equal, mixed-precision, and malformed timestamps.
- **F18 Listener-Generation Receipt Provenance:** Added per-listener generation/token and one-time `_issued_receipts` verification in `agent.py`; global `running` flag, direct calls, forged `receipt_id`, and stale callbacks after restart yield `UNVERIFIED_ORIGIN`.
- **F19–F22 Positive Evidence Strictness:** Explicit `is_physical=False` yields `NON_PHYSICAL`, missing/omitted `listener_verified` yields `UNVERIFIED_ORIGIN`, unresolved category yields `CATEGORY_UNKNOWN` (`0` cycles), and missing canonical device identity yields `MISSING_DEVICE_IDENTITY` (`0` cycles). Added `verify_linked_records()` and `reconcile_with_db()`.
- **F23 Immutable Terminal Results & Atomic Progress:** Terminal statuses ignore `pause()`/`resume()`; `save_progress()` uses same-directory temp file + `fsync` + `os.replace`; `load_progress()` handles corrupt/truncated JSON safely.
- **Managed GUI IPC & Launcher:** Replaced single-shot `acceptance_start` dialog with `AcceptanceControlDialog` wired to `acceptance_start`/`status`/`pause`/`resume`/`stop` with RBAC on `agent_main.py`. Updated `scripts/start_hardware_acceptance.ps1` to read dynamic version, avoid hardcoded user Python path, pass safe argv for spaces/Unicode, and prefer the active agent without terminating it.

### Verified
- Single-pass pytest: `149 passed / 0 failed / 0 skipped / 0 warnings` (`84.08%` raw coverage).
- Unmodified `independent_rc6/`: `24 / 26` passed (`2` unreachable patch-hook gates replaced by 20x pre-transaction barrier tests passing `20/20`).
- Compiled Windows 10 RC7 smoke (Unicode path): GUI `3.4 s` / `97.53 MB` / `53` tables, Agent `45.11 MB` avg RSS / `1.5%` avg CPU / full IPC lifecycle + launcher detection, Console `47.02 MB` / TLS `18449` open.

## [1.4.0-SECURITY-RC6] - 2026-12-24 (Sprint 14)
### Fixed
- **F8 / F9 / F10 Ordered State Transitions:** Atomic UTC-epoch checks inside `db._write_lock` in `cybershield/services/agent.py` and `cybershield/hardware/inventory.py` prevent delayed arrivals, delayed removals, and overlapping stale scans from corrupting live device state or reopening closed sessions while preserving historical observations.
- **F10 Single-Scan Canonical UUID Collision:** Updated `existing[dev.device_uuid]` immediately after `_insert_device()` in `cybershield/hardware/inventory.py`.
- **F11 / F12 Collector Proof Separation:** Separated OS event translation format from active registered collector proof; translator fixtures without an active native listener now yield `UNVERIFIED_ORIGIN` instead of `PHYSICAL_PASS`.
- **F13 Independent Category Evidence:** Added `resolve_acceptance_category()` in `cybershield/hardware/event_origin.py` and fixed `DeviceCache.get()` → `get_by_instance()` calls in `agent.py`; camera (`video4linux`) events no longer advance USB storage tests.
- **F14 / F15 / F16 Acceptance Evidence Integrity:** Enforced non-empty `session_uuid` on arrival and removal, rejected blank `event_uuid` (`MISSING_EVENT_ID`), and linked paired arrival/removal records with a persistent `cycle_uuid` across pause/resume/restart.
- Added read-only `cybershield/database/consistency.py` diagnostic (`check_device_session_consistency`).

### Verified
- Unmodified external independent suite: `18 / 18` passed (`9/9` original + `9/9` follow-up `F8`–`F16`).
- Single-pass pytest suite: `142 passed / 0 failed / 0 skipped / 0 warnings` (`84.96%` coverage).
- Compiled Windows 10 RC6 smoke: GUI (`4.39 s`, `96.36 MB`, `53` tables), Agent (`45.16 MB` avg RSS, `1.65%` CPU), Console (`46.54 MB`, TLS `18448` open).

## [1.1.0] - 2026-12-23 (Sprint 2)
### Added
- Windows headless `WM_DEVICECHANGE` + `WM_POWERBROADCAST` listener (`cybershield/collectors/windows/device_listener.py`).
- Linux `pyudev` real-time hardware event listener (`cybershield/collectors/linux/device_listener.py`).
- `DeviceCache`, bounded `HardwareEventDispatcher`, `ReconciliationCoordinator`, and enriched `SessionManager` connection timeline.
- Backward-compatible SQLite migration v2 (`notification_history`, `infrastructure_connectors`, `hardware_trust_assessments`, extra session/baseline/inspection columns).
- Hardware Integrity Matrix & 3-axis Trust Assessment (`cybershield/integrity/hardware_matrix.py`).
- 14 modular router/switch/ONT adapters (`cybershield/infrastructure/adapters/`) and disabled-by-default read-only `ConnectorRegistry`.
- Native Qt Device Relationship Map with Tree View + zoomable/pannable Graph View (`cybershield/gui/widgets/relationship_map.py`).
- `NotificationManager`, Windows SCM service wrapper, Linux `systemd` service unit & helper.
- 20 unique Sprint 2 security rules (total 72 rules).
- Validated photo/document attachment storage for Physical Inspections.
- Isolated 10k/100k/500k/1M-event SQLite benchmark script (`scripts/benchmark_db.py`).
- Full Sprint 2 documentation (`TEST_REPORT.md`, `ROUTER_COMPATIBILITY.md`, `HARDWARE_COVERAGE.md`, `FIRMWARE_VERIFICATION.md`, `INSTALLATION.md`, `USER_MANUAL.md`, `RELEASE_NOTES.md`, `KNOWN_LIMITATIONS.md`).

### Fixed & Hardened
- Fixed `OpenWrtAdapter.detect()` false-positive match on FortiGate configs.
- Added XML XXE (`DOCTYPE`/`ENTITY`) guard to generic & vendor XML imports.
- Added CSV formula-injection neutralization to exported CSV reports.
- Added timestamp freshness + nonce replay protection to loopback IPC.

## [1.0.0] - 2026-12-23
- Initial working offline-first architecture, 36-table SQLite WAL schema, 52 declarative rules, Windows/Linux collectors, baseline engine, router import/diff, firmware verification, PDF/CSV/JSON/HTML reports, headless agent, mTLS LAN console primitives, and 22-module PySide6 GUI.
