# Known Limitations — CyberShield Sentinel Pro v1.4.0-SECURITY-RC18

1. **Unsigned development binaries:** No production Authenticode or GPG code-signing certificate is configured (`CONFIGURATION_REQUIRED`). Development Ed25519 manifests ship only the public anchor (`release_manifest.pub.pem`) and never claim publisher authentication.
2. **Live SQLite database confidentiality:** Live SQLite WAL is unencrypted at rest (no `sqlcipher3`/`pysqlcipher3` driver bundled for Python 3.14.11). Deploy with BitLocker/LUKS plus the integrated AES-256-GCM encrypted backup workflow.
3. **Hardware-backed TPM/CNG (`LEVEL_A`):** Pending elevated TPM 2.0 host validation (`HARDWARE_VALIDATION_PENDING`). Current host runs `LEVEL_B_OS_PROTECTED` (Windows DPAPI).
4. **Physical USB acceptance (`G2`):** 20-cycle physical plug/unplug tests require a human operator (`HARDWARE_VALIDATION_PENDING`).
5. **Windows Service logout/reboot (`G8`) & cross-account DPAPI denial:** Not yet executed under a live dedicated Windows Service account (`PLATFORM_VALIDATION_PENDING`).
6. **1M-event DB benchmark & 1h/8h/24h endurance:** Check honest completed milestones in `DATABASE_1M_BENCHMARK.md` and `ENDURANCE_REPORT.md` — unexecuted durations are never fabricated.
7. **Interactive desktop visual sweep (`G11`):** Pending human check across resolutions/themes.
8. **Native Linux execution (`G12`) & installer compilers (`G13`):** No live Linux host, `ISCC.exe`, `makensis.exe`, or `dpkg-deb` present on this build machine.
9. **Local administrator boundary:** A compromised OS administrator controlling OS, DB, and DPAPI user context can alter local files and local-only checkpoints.
10. **Passive hardware implants:** Software monitoring cannot detect completely passive keyloggers/interposers exposing no digital interface.
