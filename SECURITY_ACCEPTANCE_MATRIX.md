# Security Acceptance Matrix — v1.4.0-SECURITY-PREVIEW

| Gate | Control | Status | Evidence / Platform Notes |
|---|---|---|---|
| **S1** | Application integrity | `PASS` | Ed25519 signed manifest + tamper/missing detection unit-tested |
| **S2** | Publisher authenticity | `NOT_CONFIGURED` | No production Authenticode/GPG code-signing cert configured |
| **S3** | Protected key storage | `PASS` (Level B) | Windows DPAPI `CryptProtectData` active + anti-downgrade + rotation (`TPM/CNG Level A` `PENDING_HARDWARE`) |
| **S4** | Sensitive data protection | `PARTIAL` | AES-256-GCM encrypted backups verified; live SQLCipher DB encryption `NOT_CONFIGURED` |
| **S5** | Administrator authentication | `PASS` | 5 roles, PBKDF2, offline RFC 6238 TOTP, lockout, expiry, one-time recovery |
| **S6** | Role enforcement | `PASS` | Server-side permission checks verified |
| **S7** | Signed security policies | `PASS` | Ed25519 signing, digest, schema & downgrade checks verified |
| **S8** | Independent event checkpoints | `PASS` | Signed checkpoints + rollback detection verified |
| **S9** | Offline update authenticity | `PASS` | Ed25519 manifest, SHA-256, downgrade & traversal rejection |
| **S10** | Service privilege separation | `PARTIAL` | Standard-user GUI, loopback token+replay IPC, SCM/systemd templates |
| **S11** | Evidence preservation | `PASS` | Immutable Stage A + HMAC `event_enrichments`; zero auto-deletion |
| **S12** | Authorized recovery | `PASS` | One-time recovery codes + verified plain & encrypted backups |
| **S13** | Dependency integrity | `PASS` | CycloneDX `SBOM.json` (`33` packages) + pinned wheels workflow |
| **S14** | Untrusted input handling | `PASS` | XXE, CSV formula, JSON depth, ZIP traversal/bomb, control chars, allowlist |
| **S15** | Existing capability preservation | `PASS` | All 72 rules, 22 GUI modules, 14 adapters, 71 prior tests preserved |
| **S16** | Security performance overhead | `PASS` | Zero full-manifest check on hot device path; incremental scan remains `< 2 s` |
