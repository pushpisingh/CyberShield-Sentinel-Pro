# Defensive Security Review (v1.2.0)

| Area | Control Implemented | Verified Status |
|---|---|---|
| Secret Redaction | JSON, XML, plain-text, PEM, CLI, Authorization headers redacted before DB persistence/export | `UNIT_TESTED` |
| XML Safety | `DOCTYPE` / `ENTITY` declarations rejected before `ElementTree.fromstring` (XXE guard) | `UNIT_TESTED` |
| CSV Export Safety | Leading `=`, `+`, `-`, `@`, `\t`, `\r` neutralized with `'` | `UNIT_TESTED` |
| Loopback IPC | Bound strictly to loopback + constant-time bearer token + ±60s timestamp + nonce replay guard | `UNIT_TESTED` |
| Central Management | Mandatory ECDSA mTLS (`CERT_REQUIRED`), explicit enrollment & revocation | `UNIT_TESTED` |
| Evidence Vault | Extension allowlist, 20 MB cap, `0600` file mode where supported, SHA-256 verification, access log | `UNIT_TESTED` |
| Rules Engine | Declarative JSON only — zero `eval`/`exec`/arbitrary Python execution | `UNIT_TESTED` |
| Database Backup | Online SQLite backup API + SHA-256 sidecar + `PRAGMA integrity_check` before restore | `UNIT_TESTED` |
| Audit & Event Integrity | HMAC-SHA256 hash chains (documented limit against full local admin with key access) | `UNIT_TESTED` |
| Read-Only Default | Zero automatic modification of routers, firmware, drivers, or OS policies | `IMPLEMENTED` |

### Remaining Risks
- Local administrators with full access to both `cybershield.db` and `keys/hmac_chain.key` can recompute hash chains unless digests are exported offline or synced to the mTLS console.
- No OS code-signing certificate is configured for release binaries yet.
