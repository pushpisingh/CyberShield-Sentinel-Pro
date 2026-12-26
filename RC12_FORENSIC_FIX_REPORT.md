# CyberShield Sentinel Pro — RC12 Forensic Investigation & Fix Report

**Organization:** Centorion Consultancies  
**Release:** `1.4.0-SECURITY-RC12` (from `1.4.0-SECURITY-RC11`)  
**Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC11_before_rc12.zip` (`293` files, `534,664` bytes, SHA-256 `2c174c5df0360c264e80ee4a5a10831bdd8c3f80bf3d35e66d15cf0b71d67653`)  
**Forensic Source:** Read-only SQLite backup (`URI mode=ro`) + copied `acceptance_progress.json` and `logs/acceptance_diagnostics.jsonl` from `%LOCALAPPDATA%\CentorionConsultancies\CyberShieldSentinelPro` (live evidence untouched; serial numbers redacted as `<SER_1>` / `<SER_2>`).  
**Status:** `READY_FOR_REAL_WINDOWS_USB_RETEST` (`G2` remains `HARDWARE_VALIDATION_PENDING` until the operator completes a genuine cycle)

---

## 1. Confirmed Phase 1/2 Forensic Evidence (Windows 10 `DESKTOP-ARR0LSB`)

Every one of the 7 physical plug/unplug cycles between `12:14:56` and `12:18:04` (`46` security events total) followed the exact same Windows 10 notification signature:

- **Plug:** `ARR USB (len=84)` → `+15–20 ms` `ARR USBSTOR (len=116)` → `+100–350 ms` `ARR VOLUME (len=0)`
- **Unplug:** `REM USBSTOR (len=116)` → `+2–12 ms` `REM USB (len=84)` → `+80–180 ms` `REM VOLUME (len=0)`

### Exact Redacted Correlation Table (Cycle `f3f28ff2` in Run `b1374e63` & Cycle `df91a5fd` in Run `18b63a53`)

| Timestamp (UTC) | Action | Interface / Path (Redacted) | Device UUID | Session UUID | Event UUID | Cycle UUID | Prev → Next State | Decision / Rejection |
|---|---|---|---|---|---|---|---|---|
| `12:15:11.490` | `arrival` | `\\?\USB#VID_346D&PID_5678#<SER_1>#...` (`len=84`) | `029040bd` | `0b4748cb` | `d2f62600` | `f3f28ff2` | `insert` → `CLASSIFICATION_PENDING` → `remove` | Accepted (parent via Stage B) |
| `12:15:11.505` | `arrival` | `\\?\USBSTOR#Disk&Ven_VendorCo&Prod_ProductCode&Rev_2.00#<SER_1>&0#...` (`len=116`) | `a1fb0eff` | `1f0bb9c8` | (child) | — | `remove` → `remove` | **`unexpected_action_for_state`** |
| `12:15:11.615` | `arrival` | `DBT_DEVTYP_VOLUME` (`len=0`, `hardware-event`) | — | — | — | — | `remove` → `remove` | Ignored/noise |
| `12:15:19.178` | `removal` | `\\?\USBSTOR#Disk&...#<SER_1>&0#...` (`len=116`, **80 ms before parent**) | `a1fb0eff` | `1f0bb9c8` | `63ec2517` | `f3f28ff2` | `remove` → `INCOMPLETE` | **`DEVICE_MISMATCH` — leaked into `cycle_events`!** |
| `12:15:19.184` | `removal` | `\\?\USB#VID_346D&PID_5678#<SER_1>#...` (`len=84`) | `029040bd` | `0b4748cb` | `6f9df7e9` | `f3f28ff2` | `INCOMPLETE` → `INCOMPLETE` | **`expected_2_events_got_3`** |
| `12:15:19.307` | `removal` | `DBT_DEVTYP_VOLUME` (`len=0`, `hardware-event`) | — | — | — | — | `INCOMPLETE` → `INCOMPLETE` | **`CATEGORY_UNKNOWN`** (overwrote last rejection) |
| `12:17:15.723` | `arrival` | `\\?\USB#VID_346D&PID_5678#<SER_1>#...` (`len=84`) | `029040bd` | `30a80436` | — | `df91a5fd` | `insert` → `remove` | Accepted (parent) |
| `12:18:00.791` | `removal` | `\\?\USBSTOR#Disk&...#<SER_1>&0#...` (`len=116`) | `a1fb0eff` | `5e47cb24` | — | `df91a5fd` | `remove` → `INCOMPLETE` | **`DEVICE_MISMATCH` — leaked into `cycle_events`!** |
| `12:18:00.804` | `removal` | `\\?\USB#VID_346D&PID_5678#<SER_1>#...` (`len=84`) | `029040bd` | `30a80436` | — | `df91a5fd` | `INCOMPLETE` → `INCOMPLETE` | **`expected_2_events_got_3`** |
| `12:18:00.892` | `removal` | `DBT_DEVTYP_VOLUME` (`len=0`, `hardware-event`) | — | — | — | — | `INCOMPLETE` → `INCOMPLETE` | **`CATEGORY_UNKNOWN`** |

**Additional forensic findings:**
- One physical USB flash drive created **4 rows** in `hardware_devices` (`029040bd`, `a1fb0eff`, `86abb836`, `5f4d09c5`) and **2 concurrent `device_sessions`** per plug.
- `event_session_links` had `test_run_uuid=None` and `cycle_uuid=None` on all rows because atomic binding only ran after `verify_linked_records()` succeeded.
- `acceptance_progress.json` did not persist `classification_status`, `last_observed_category`, `last_detected_device_name`, or `last_classification_source`, causing `idle` / `none` on restore.
- All 12 `HID#` composite notifications from an unrelated mouse/keyboard at `12:20:38` also hit `acceptance_controller` with `CATEGORY_UNKNOWN`.

---

## 2. Root-Cause Fixes Implemented (RC12)

1. **`cybershield/collectors/windows/device_listener.py`:** Added `_DEV_BROADCAST_HDR`, `_DEV_BROADCAST_VOLUME`, `_unitmask_to_drives()`, and `_extract_wm_devicechange_payload()`. `DBT_DEVTYP_VOLUME` (`2`) is classified as `volume_event: True` (`bus_type="VOLUME"`, drive letters preserved); untyped empty broadcasts (`unknown` with no path) are dropped (`None`).
2. **`cybershield/hardware/identity.py` & `cybershield/hardware/device_cache.py`:** Added `canonical_device_path_stem()` (matches `\\?\USBSTOR#...#{GUID}` with WMI `USBSTOR\...` without altering raw stored paths) and `is_reliable_usb_serial()` (rejects port-path IDs containing `&`, placeholders, and `<4`-char tokens so serial-less devices never merge). Added `_by_stem` index in `DeviceCache`.
3. **`cybershield/services/agent.py`:**
   - Added physical USB lifecycle grouping (`_usb_groups` / `_iface_to_group`) keyed by `USB_SERIAL:<serial>` for reliable serials only.
   - Parent `USB#` + child `USBSTOR#` share **one** canonical `device_uuid`, **one** `session_uuid`, **one** `canonical_device_key`, and preserve friendly name (`VendorCo ProductCode`), `observed_category`, `classification_source`, and `classification_confidence` across both halves (whether parent-first or child-first on arrival **and** removal!).
   - Peer interface removal while the partner interface is still open is recorded in `security_events` (`interface_removed_waiting_peer`) without prematurely closing the session or submitting a mismatched removal.
   - `volume_event` / `VOLUME` broadcasts are logged in `security_events` (`volume_event_ignored`) and never open/close sessions or enter Acceptance.
   - `HID` peripheral chatter is logged (`unrelated_peripheral_ignored`) during active storage acceptance runs without overwriting state or rejection reasons.
4. **`cybershield/hardware/acceptance_wizard.py`:**
   - Moved `self.cycle_events.append(entry)` to execute **after** duplicate/run/identity/device/session/closed pre-checks pass; rejected removals are preserved in `self.rejected_events` and never poison `cycle_events` with `expected_2_events_got_3`.
   - Persisted and restored all display/classification fields (`classification_status`, `last_detected_device_name`, `last_detected_device_path`, `last_observed_category`, `last_classification_source`, `last_classification_confidence`, `last_connection_status`, `last_native_notification_at`, `last_accepted_event`, `last_rejected_event`, `failed_cycles`, `rejected_events`).
   - Upgraded `restart_failed_cycle()` to preserve `failed_cycles`, `rejected_events`, and `cycles_completed` while cleanly re-arming `awaiting_action='insert'`.
   - Added `operator_instruction()` (`INSERT USB DEVICE`, `VERIFYING DEVICE`, `SAFELY REMOVE DEVICE`, `CYCLE VERIFIED — INSERT USB DEVICE`, `CYCLE INCOMPLETE — RETRY REQUIRED`, `PAUSED`, `ALL CYCLES VERIFIED`).
5. **`agent_main.py`:** Added RBAC-protected `acceptance_retry` IPC command.
6. **`cybershield/gui/main_window.py`:** Upgraded `AcceptanceControlDialog` to a resizable (`780×620`, min `640×500`) layout with color-coded instruction banner, large progress bar + separate `Verified` / `Pending` / `Failed` counts, prominent friendly device name + connection state, separate **Last Accepted Event** and **Last Rejected Event**, expandable copyable full device details panel, **Retry Failed Cycle** button, and non-blocking `750 ms` auto-refresh.

---

## 3. Before vs After (Sanitized Replay & Verification)

| Check | RC11 Real Result | RC12 Verified Result |
|---|---|---|
| Real sequence replay (`USB#`→`USBSTOR#`→`VOL`→`DEVNODES`→`USBSTOR#` rem→`USB#` rem→`VOL` rem) | `0/20`, `DEVICE_MISMATCH`, `expected_2_events_got_3`, `CATEGORY_UNKNOWN` | **`1/1 PHYSICAL_PASS`**, **`1` session**, **`2` bound `event_session_links`**, **`0` errors**, both HMAC chains OK |
| Immutable `independent_rc9/adapted` | `30 / 30` | **`30 / 30` OK** (`16.841 s`, `0` ResourceWarnings) |
| Immutable `test_rc8_followup.py` | `5 / 5` | **`5 / 5` OK** (`3.172 s`, `0` ResourceWarnings) |
| Immutable `test_rc9_followup.py` | `5 / 5` | **`5 / 5` OK** (`3.188 s`, `0` ResourceWarnings) |
| Single-pass `pytest tests` | `164 passed / 0 failed` | **`169 passed / 0 failed / 0 skipped / 0 warnings`** (`270.24 s`, `82.45%` coverage, `9,951` stmts) |
| Production benchmark (`1,000` obs) | `59.2 obs/sec` | **`62.8 obs/sec`** (`15.91 s`, `35.11 MB` RSS, `0` drops, both HMAC chains OK) |
| Compiled GUI smoke (Unicode path) | `6.39 MB` / `0.91 s` / `97.34 MB` | **`6.40 MB` / `2.9 s` / `97.79 MB` / `54` tables** |
| Compiled Agent smoke (Unicode path) | `3.07 MB` / `45.05 MB` / restart OK | **`3.08 MB` / `45.05 MB` avg RSS / `3.33%` CPU / `retry=true` / `same_run_id=true`** |
| Compiled Console smoke (Unicode path) | `3.86 MB` / `46.70 MB` / TLS `18453` | **`3.86 MB` / `46.84 MB` / TLS `18454` open** |
| Launcher `-DryRun` | Exit `0` | **Exit `0`** (`v1.4.0-SECURITY-RC12`) |

---

## 4. Key Remaining Limitation
- **`G2` Physical USB Acceptance:** **`HARDWARE_VALIDATION_PENDING`** — Replay tests are explicitly synthetic. Physical acceptance requires a genuine operator-executed insert/remove cycle on Windows 10 using RC12. See `KNOWN_LIMITATIONS.md` for all other unchanged gates (Authenticode/GPG, SQLCipher, TPM `LEVEL_A`, Windows Service logout/reboot, 1M benchmark / endurance, Linux host, installer compilers).
