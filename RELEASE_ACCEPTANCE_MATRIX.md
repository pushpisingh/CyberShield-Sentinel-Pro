# Release Acceptance Matrix — CyberShield Sentinel Pro v1.4.0-SECURITY-RC2

Separate release readiness assessments using honest verification statuses. **Unit tests alone never mark a component production-verified.**

| Release Area | Status | Basis / Outstanding Requirement |
|---|---|---|
| **Windows standalone (`CyberShield-Sentinel-Pro.exe`)** | `PARTIALLY_VERIFIED` | Compiled, Unicode-path launch OK (`3.73 s`, `104.04 MB` RSS, `52` user tables), `106/106` tests; pending `G11` manual visual pass & Authenticode signing |
| **Windows portable (`Portable-x64.zip`)** | `PARTIALLY_VERIFIED` | Genuine EXE bundle (no Python needed), secret-leak clean, checksummed; pending clean non-dev PC test |
| **Windows endpoint agent (`CyberShield-Agent.exe`)** | `PARTIALLY_VERIFIED` | Compiled, IPC + RBAC + 30.11 s endurance + restart checkpoint `[1, 2]` verified (`42.90 MB` avg RSS); pending `G2` physical USB, `G8` service reboot, and 1h/8h/24h endurance |
| **Windows management console (`CyberShield-Console.exe`)** | `VERIFIED` (dev/loopback) | Compiled (`46.24 MB` RSS), mTLS `CERT_REQUIRED`, peer CN == `endpoint_id`, `/api/v1/health`, `/api/v1/checkpoint`, multi-agent/rogue/revoked tests passed |
| **Database scale & integrity (`1M` events)** | `VERIFIED` | `1,000,000` events in `114.59 s`, `272.64 MB`, `page_100 p50=0.336 ms`, `backup=6.45 s`, `restore=73.81 s`, all migration paths `v1/v2/v3` verified |
| **Linux application & `.deb` package** | `PLATFORM_VALIDATION_PENDING` | No native Linux host or `dpkg-deb` in build environment |
| **Windows installer (`Setup-x64.exe`)** | `BUILD_TOOL_UNAVAILABLE` | `ISCC.exe` (Inno Setup) and `makensis.exe` (NSIS) not installed; `.iss` script ready |
| **Publisher code signing** | `CONFIGURATION_REQUIRED` | No Authenticode / GPG production signing certificate configured |
| **Hardware-backed key protection (`LEVEL_A` TPM)** | `HARDWARE_VALIDATION_PENDING` | Active host uses `LEVEL_B_OS_PROTECTED` (Windows DPAPI) |
| **Live DB at-rest encryption (`SQLCipher`)** | `CONFIGURATION_REQUIRED` | No `sqlcipher3`/`pysqlcipher3` wheel for Python 3.14.11; BitLocker/LUKS + AES-256-GCM backups active |
| **Independent evidence storage** | `PARTIALLY_VERIFIED` | Local, removable media export, and mTLS console checkpoint modes implemented & tested; off-host storage must be configured by admin |
| **Enterprise deployment** | `PARTIALLY_VERIFIED` | 15-op RBAC matrix, dual control, asset registry, policy profiles, scheduler, coverage matrix, and disaster recovery drill verified; pending live multi-host rollout & signed builds |
