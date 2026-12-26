# Hardware Coverage & Realistic Detection Capabilities

## Observed Live Coverage (Windows 10 — `LENOVO 20351`)
- **Active sources:** `windows_cim`, `psutil`, `windows_neighbor_table`, headless Win32 `WM_DEVICECHANGE` listener
- **Discovered on host:** 43 hardware devices across 21 categories + 2 LAN neighbor entries
- **Unavailable on non-elevated host (reported transparently):** `secure_boot` (access denied), `tpm` (access denied)

## Linux Coverage
- **Implemented:** `sysfs` DMI (motherboard/BIOS), `sysfs` USB, `sysfs` TPM, `/proc/net/arp`, and `pyudev` live listener (`add`, `remove`, `change`, `bind`, `unbind`)
- **Status:** Fixture/unit-tested on Windows; native Linux host execution pending.

## Realistic Detection Feasibility
| Modification / Threat | Feasibility | Evidence Required |
|---|---|---|
| Unauthorized USB drive / keyboard / network adapter | High | OS PnP / udev enumeration |
| Changed RAM / SSD / motherboard | High (when serials exposed) | Approved hardware baseline |
| Modified router configuration | High | Authorized configuration export |
| Router replacement | High | Serial / hardware revision / identity |
| Unexpected firmware version | High | Exposed firmware version field |
| Modified firmware retaining identical version | Requires attestation | Cryptographic measurement / TPM |
| Passive hardware keylogger (no digital interface) | Low (physical only) | Physical inspection & tamper seal |
| Hidden PCB implant exposing no bus interface | Outside software visibility | Specialist physical examination |
