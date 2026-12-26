# Windows Device Listener Validation (v1.2.0)

## Defect Found & Fixed in Sprint 3
The v1.1.0 listener used `HWND_MESSAGE` (a message-only window). On Windows, message-only windows do **not** receive ordinary broadcast `WM_DEVICECHANGE` or `WM_POWERBROADCAST` notifications.

## Sprint 3 Upgrade (`cybershield/collectors/windows/device_listener.py`)
- Replaced `HWND_MESSAGE` with a **hidden top-level window** (`WS_OVERLAPPED`, `parent=0`, not visible).
- Added explicit **`RegisterDeviceNotificationW`** registration for four interface GUID classes:
  - `usb`: `{A5DCBF10-6530-11D2-901F-00C04FB951ED}`
  - `disk`: `{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}`
  - `hid`: `{4D1E55B2-F16F-11CF-88CB-001111000030}`
  - `network`: `{CAC88484-7515-4C03-82E6-71A87ABAC361}`
- Explicit `UnregisterDeviceNotification` cleanup on `WM_CLOSE` and `finally`.
- Tracks `listener_registered`, `listener_running`, `registered_classes`, `failed_classes`, `native_event_count`, `failed_callbacks`, and `verified_by_event`.

## Measured Live Verification (`DESKTOP-ARR0LSB`, Windows 10 `10.0.19044`)
- `window_mode`: `hidden_top_level`
- `listener_registered`: `true`
- `listener_running`: `true`
- `registered_classes`: `["usb", "disk", "hid", "network"]`
- `failed_classes`: `{}`
- `verified_by_event`: `false` *(intentionally remains `false` until a real physical device event is received during acceptance testing)*
