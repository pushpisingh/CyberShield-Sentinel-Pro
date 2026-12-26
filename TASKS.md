# CyberShield Sentinel Pro — Tasks & Roadmap (v1.1.0)

## Completed
- [x] Source checkpoint (`.checkpoints/v1.0.0_source_backup.zip`) & regression baseline
- [x] Windows native `WM_DEVICECHANGE` + `WM_POWERBROADCAST` headless listener
- [x] Linux `pyudev` real-time listener (`add`/`remove`/`change`/`bind`/`unbind`)
- [x] `DeviceCache`, bounded `HardwareEventDispatcher`, `ReconciliationCoordinator`
- [x] Backward-compatible SQLite migration v2 + enriched `SessionManager` timeline
- [x] Hardware Integrity Matrix & 3-axis Trust Assessment (Risk / Confidence / Coverage)
- [x] Modular router/switch/ONT adapter framework (14 adapters) + XXE guard + disabled-by-default `ConnectorRegistry`
- [x] Validated inspection photo/document attachment storage (type/size caps + SHA-256)
- [x] Native Qt Device Relationship Map (Tree View + interactive Graph View)
- [x] `NotificationManager` with cooldown, quiet hours, and persistent history
- [x] Windows SCM service wrapper & Linux `systemd` unit + generator
- [x] 20 additional unique security rules (total: **72 rules**)
- [x] Security hardening (IPC replay protection, CSV formula-injection neutralization, XML XXE guard)
- [x] Expanded automated tests (`24/24` passing, `79%` total coverage)
- [x] Sprint 2 documentation deliverables

## Remaining for Production Readiness (v1.1.0 RC / v1.2.0)
- [ ] Live desktop visual inspection at `1366×768` (Dark & Light themes)
- [ ] Complete `PERFORMANCE_REPORT.md` once 1M-event benchmark finishes
- [ ] Optimize Windows initial CIM scan below 8s (explore native `win32com` WMI vs 3.17s PowerShell spawn)
- [ ] Raise overall test coverage from 79% to ≥85% (interactive `pytest-qt` dialog click flows)
- [ ] Native Linux host validation (Kali / Parrot / Mint / Ubuntu / Debian)
- [ ] Build & verify compiled Windows PyInstaller/Portable/Installer and Linux `.deb` packages
- [ ] Elevated Windows live verification of `Secure Boot`, `TPM`, and `Event Log`
- [ ] Optional live read-only SNMPv3 / NETCONF / RESTCONF protocol drivers
