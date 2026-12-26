# CyberShield Sentinel Pro — Release Notes (v1.1.0 / Sprint 2)

**Date:** 2026-12-23  
**Organization:** Centorion Consultancies

## Highlights
- **Hybrid Real-Time Hardware Monitoring:** Native headless Windows `WM_DEVICECHANGE` + `WM_POWERBROADCAST` listener (live-verified on Windows 10), Linux `pyudev` listener (`add`/`remove`/`change`/`bind`/`unbind`), thread-safe `DeviceCache`, bounded `HardwareEventDispatcher` with deduplication & overflow gap alerts, and `ReconciliationCoordinator`.
- **Hardware Connection Timeline:** Backward-compatible SQLite schema migration v2 enriches `device_sessions` with device name, category, manufacturer, port, parent, approval/risk at connect, and filterable timeline (`all`, `today`, `yesterday`, `7d`, `30d`, `custom`).
- **Hardware Integrity Matrix & 3-Axis Trust:** Component-by-component integrity matrix (`ADDED`, `REMOVED`, `MODIFIED`, `REPLACED`, `UNCHANGED`, `UNAVAILABLE`, `UNVERIFIED`, `EXPECTED_MAINTENANCE`) separating **Risk Score**, **Evidence Confidence**, and **Verification Coverage**.
- **14 Router/Switch/ONT Adapters:** Dedicated parsers & capability registry for MikroTik RouterOS, OpenWrt UCI, Cisco IOS/IOS-XE, Fortinet, Ubiquiti, TP-Link, D-Link, Huawei ONT, ZTE ONT, Syrotech ONT, Netlink ONT, Sophos, Aruba, and Generic — with XXE guard, secret redaction, and disabled-by-default `ConnectorRegistry`.
- **72 Security Rules:** Preserved all 52 original rules and added 20 unique Sprint 2 rules (`HW016–HW018`, `FW008–FW009`, `RT013–RT018`, `NET011–NET012`, `SYS009–SYS015`).
- **Device Relationship Map:** Lightweight native Qt Tree View + zoomable/pannable Graph View showing evidence-supported relationships only.
- **Security Hardening:** IPC replay protection (`ts` + `nonce`), CSV formula-injection neutralization, XML `DOCTYPE`/`ENTITY` rejection, and validated photo/document attachment storage (type & size caps + SHA-256).
- **Service Wrappers & Notifications:** Windows SCM (`pywin32`) service wrapper, Linux `systemd` unit + helper, and `NotificationManager` with cooldown, quiet hours, and persistent history.
