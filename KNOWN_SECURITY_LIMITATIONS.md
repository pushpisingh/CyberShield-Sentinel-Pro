# Known Security Limitations — v1.4.0-SECURITY-RC1

1. **Local administrator trust boundary:** A compromised OS administrator controlling the OS, database file, and DPAPI user context can modify local files, keys, and local-only checkpoints. Export checkpoints to offline removable media or an enrolled mTLS central console for independent rollback detection.
2. **Live SQLite database confidentiality:** Live SQLite WAL is **not** encrypted at rest (no `sqlcipher3`/`pysqlcipher3` driver bundled for Python 3.14.11). Rely on BitLocker/LUKS plus the integrated AES-256-GCM encrypted backup workflow.
3. **Publisher code signing (`S2`):** Windows/Linux development releases are **unsigned** (`Authenticode` / GPG signing certificate `NOT_CONFIGURED`). Development release manifests (`trust_tier: development`) are explicitly labeled and never presented as publisher authentication.
4. **Hardware-backed TPM/CNG (`LEVEL_A`):** Requires an elevated Windows host with compatible TPM 2.0 (`PENDING_HARDWARE`). Current host operates at `LEVEL_B_OS_PROTECTED` (Windows DPAPI).
5. **Physical hardware acceptance (`G2`), Windows service reboot (`G8`), 1M-event HDD benchmark (`G9`), interactive desktop sweep (`G11`), native Linux (`G12`), and installer compilers (`G13`):** Documented honestly as pending/unavailable on this host.
6. **Passive hardware implants:** Software monitoring cannot detect completely passive keyloggers or interposers that expose no digital interface.
7. **Single-machine Windows DPAPI validation:** Cross-account DPAPI denial and pre-login service-account key isolation have not yet been executed on a second Windows account or live Windows Service (`PENDING_MANUAL_VALIDATION`).
