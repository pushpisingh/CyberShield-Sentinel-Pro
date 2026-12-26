# Physical Hardware Validation Status (v1.3.0-RC2)

Status: **`PENDING_PHYSICAL_TEST`** — physical plug/unplug acceptance testing requires human interaction with authorized hardware. No simulated events are ever recorded as physical acceptance.

- Live Windows listener (`hidden_top_level` + `RegisterDeviceNotificationW`) is **registered and running** for `usb`, `disk`, `hid`, and `network` interface GUIDs (`failed_classes={}`).
- `verified_by_event` remains honestly **`false`** until an actual physical insertion/removal event is received.
- All 12–13 device categories support 20-cycle guided verification via `cybershield/hardware/acceptance_wizard.py`.
