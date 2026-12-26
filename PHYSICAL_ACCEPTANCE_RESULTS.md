# Physical Hardware Acceptance Results — v1.4.0-SECURITY-RC2

## Status: `HARDWARE_VALIDATION_PENDING`
Physical insertion and removal cycles require a human operator physically plugging and unplugging authorized hardware. **Zero physical acceptance results have been fabricated.**

## Required Test Categories (Ready in Guided Acceptance Wizard)
- USB flash drive (`0 / 20` physical cycles completed)
- USB Wi-Fi adapter (`0 / 20` physical cycles completed)
- Android mobile phone (`0 / 20` physical cycles completed)
- USB keyboard (`0 / 20` physical cycles completed)
- USB mouse (`0 / 20` physical cycles completed)

## Launcher & Tooling Ready
- Guided physical acceptance wizard (`cybershield/hardware/acceptance_wizard.py` + `scripts/start_hardware_acceptance.ps1`).
- Native Windows device listener (`cybershield/collectors/windows/device_listener.py`) upgraded to hidden top-level `WS_OVERLAPPED` window + explicit `RegisterDeviceNotificationW` (`usb`, `disk`, `hid`, `network`).
- `verified_by_event` remains honestly `false` until a real physical arrival/removal notification is received.
