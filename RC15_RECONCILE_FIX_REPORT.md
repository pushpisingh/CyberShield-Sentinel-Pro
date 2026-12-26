# CyberShield Sentinel Pro — RC15 Disconnect Reconciliation & UI Fixes Report

**Organization:** Centorion Consultancies  
**Release:** `1.4.0-SECURITY-RC15` (from `1.4.0-SECURITY-RC14`)  
**Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC14_before_rc15.zip` (`301` files, `569,854` bytes, SHA-256 `a264ce2f5d24dec3b6a0763a3a5320bc1ab6da2ad4646f777ed692e3c3c7b0d1`)

## Root Cause Found (Why `Scan Now` Still Showed `External USB: 2`)
- Live WMI confirmed **`0`** `346D`/`USBSTOR` flash drives were plugged in, yet `hardware_devices` kept the legacy WMI rows marked `connected=1`.
- In `cybershield/hardware/inventory.py` line 208, `partial_inventory = bool(collection.unavailable_sources)` skipped absent-device disconnect reconciliation for **ALL** devices whenever optional `tpm` or `secure_boot` was unavailable on older laptops like the Lenovo IdeaPad G50-70.

## Fixes Implemented
1. **`cybershield/hardware/inventory.py`:** Scoped `partial_inventory` blocking to real enumeration collectors — missing optional security chips (`tpm`, `secure_boot`, `chassis_intrusion`) no longer block USB/Bluetooth/disk disconnect reconciliation (while never falsely disconnecting those unavailable chip rows themselves).
2. **`cybershield/services/agent.py`:** On native USB removal, also mark any legacy duplicate WMI/raw rows sharing the exact canonical stem or reliable serial as `connected=0` immediately (closing their sessions too) without waiting for the next WMI scan.
3. **`cybershield/gui/main_window.py`:**
   - Widened columns on `03 Hardware Inventory`, `04 USB Security` (fixes squeezed `eria` header → `Serial`), `15 Device Approvals` (visible `Connected`, `Serial / ID`, `Approval`), and `Live Security Activity` (`Event` `124 px` + friendly `Baseline OK` / `FW Changed` / `Reconnected` labels).
   - Filtered disconnected ghost rows (like `0000:0002`, `Connected = No`) out of `External Plugged-in USB Only`.
   - Added `Physical Devices Only` / `All Windows PnP (Expert)` toggle + friendly names on `15 Device Approvals`.
   - Added right-click context menu (`Open 12-Tab Passport` / `Approve Device` / `Restrict Device` / `Mark Unreviewed`) on `03 Hardware Inventory` and `04 USB Security`.

## Verification
- **Immutable `independent_rc9/`:** `adapted` **`30 / 30`** (`17.576 s`) | `test_rc8_followup.py` **`5 / 5`** (`2.837 s`) | `test_rc9_followup.py` **`5 / 5`** (`0` ResourceWarnings).
- **Single-pass `pytest tests`:** **`176 passed / 0 failed / 0 skipped / 0 warnings`** (`277.06 s`, `82.53%` coverage across `10,398` statements).
