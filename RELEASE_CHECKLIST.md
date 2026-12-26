# Release Checklist — CyberShield Sentinel Pro v1.2.0

- [x] Source checkpoint saved (`.checkpoints/v1.1.0_source_backup.zip`, secrets/DB excluded)
- [x] All 36 original DB tables + backward-compatible v2 migration preserved
- [x] All 72 unique declarative security rules preserved and validated
- [x] All 22 GUI modules + 12-tab Hardware Digital Passport PDF export preserved
- [x] Windows listener upgraded from `HWND_MESSAGE` to hidden top-level window + `RegisterDeviceNotificationW`
- [x] Windows scan optimized from `14.42 s` (PowerShell) to **`6.236 s`** (in-process COM WMI)
- [x] Defensive security review completed (XXE, CSV injection, IPC replay, Vault limits, redaction)
- [ ] Physical 20-cycle hardware acceptance testing (`HARDWARE_ACCEPTANCE_REPORT.md` — requires human)
- [ ] Live interactive desktop visual review at `1366×768` (Dark & Light themes)
- [ ] Native Linux validation (Kali / Parrot / Mint / Ubuntu / Debian)
- [ ] 500k / 1M event offline HDD benchmark & 24-hour endurance run
- [ ] Compiled signed Windows `.exe`/installer & Linux `.deb` release artifacts

**Release status:** Engineering Release Candidate (`VALIDATION_PENDING` for physical hardware, native Linux, and compiled installers — **not** marked production-ready until checklist completes).
