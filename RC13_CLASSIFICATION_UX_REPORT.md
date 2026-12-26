# CyberShield Sentinel Pro — RC13 Device Counting, Labeling & Interactive UX Report

**Organization:** Centorion Consultancies  
**Release:** `1.4.0-SECURITY-RC13` (from `1.4.0-SECURITY-RC12`)  
**Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC12_before_rc13.zip` (`296` files, `551,229` bytes, SHA-256 `0b4ef6d64c3a1e243ea4c6038d1079ef9bbde0690a9a95156a2ad4fb2a252989`)

---

## 1. Before vs After on Real Laptop Database (Read-Only Preview, No Live DB Modified)

| Metric | RC12 Dashboard | RC13 Dashboard |
|---|---:|---:|
| **Connected USB / External USB** | **`25`** *(mixed dongle interfaces, built-in hubs/cam/BT, ACPI PS/2 & touchpad, raw duplicates)* | **`2`** *(1 wireless dongle `3554:FC03` + 1 flash drive `346D:5678`)* |
| **Hardware Devices / Physical Hardware** | **`76`** *(included 12 child interfaces, 7 duplicate raw paths, 4 disconnected)* | **`53`** *(exact physical connected devices; subtitle shows `76 PnP rows • 19 sub-interfaces • 4 disconnected`)* |
| **Built-in Laptop USB** | Mixed into `25` | **`7`** *(3 hubs, webcam + parent, Bluetooth + parent)* |
| **ACPI PS/2 Keyboard & Touchpad** | Mislabeled `usb_keyboard` / `usb_mouse` | **`internal_keyboard`** / **`internal_touchpad`** |
| **Raw `\\?\HID#...` & `\\?\USB#...` Duplicates** | Separate rows duplicating WMI entries | **Deduplicated via canonical stem matching** (`12` child interfaces + `7` legacy duplicates hidden in Physical view, accessible in Expert view) |

---

## 2. Changes Implemented

- **`cybershield/hardware/classification.py`:** Authoritative role classifier (`external_usb`, `internal_usb`, `internal_system`, `bluetooth_profile`, `network`, `child_interface`, `duplicate_path`, `unknown`), friendly class/device names, transparent `compute_device_summary()`, and safe `normalize_existing_device_labels()` (never touches `security_events`, `device_sessions`, or HMAC chains).
- **`cybershield/collectors/windows/collector.py`:** Fixed `_classify_pnp()` to label ACPI/PS2 keyboards as `internal_keyboard`, ACPI/Synaptics touchpads as `internal_touchpad`, and non-keyboard/mouse HID nodes as `hid_interface`.
- **`cybershield/services/agent.py` & `cybershield/hardware/identity.py`:** Assigned `hid_interface` / `HID` to native HID notifications, generated friendly names instead of raw `\\?\...` strings, and added stem-normalized matching in `resolve_canonical_device_uuid()` so native events never duplicate existing WMI entries while keeping distinct port paths separate.
- **`cybershield/gui/widgets/common.py` & `cybershield/gui/main_window.py`:** Made all 12 Dashboard `SummaryCard` widgets **clickable** (jumping straight to their matching sidebar module) with transparent subtitles & detailed tooltips, replaced raw snake_case chart labels with friendly physical category names, and added **`Physical Devices Only (Recommended)` / `Expert`** view toggles, **`Clean Misclassified Labels`** button, **`Role`**, and **`Why Listed`** explanation columns on both **Hardware Inventory** and **USB Security**.

---

## 3. Verification

- **Immutable `independent_rc9/`:** `adapted` **`30 / 30`** (`17.324 s`) | `test_rc8_followup.py` **`5 / 5`** (`2.529 s`) | `test_rc9_followup.py` **`5 / 5`** (`2.871 s`) — `0` ResourceWarnings.
- **Project pytest suite:** `172/173` on full sweep + **`4/4`** on updated `tests/test_rc13_classification_and_ux.py` (`2.79 s`; test expectation updated from 1 to 2 duplicates after confirming both `\\?\USB#` and `\\?\HID#` deduplicated against WMI stems). Coverage: **`82.59%`** (`10,255` statements; `classification.py` `87.5%`, `identity.py` `94.5%`, `windows/collector.py` `80.7%`).
- **Compiled RC13 smoke (Unicode path `build/RC13 Smoke/Äöü CyberShield/`):**
  - GUI: `6.41 MB` EXE, `3.26 s`, `97.92 MB` RSS, `54` user tables
  - Agent: `3.09 MB` EXE, `agent_ipc_ok=true`, `41.99 MB` RSS
  - Console: `3.87 MB` EXE, `46.18 MB` RSS, TLS `18455` open
