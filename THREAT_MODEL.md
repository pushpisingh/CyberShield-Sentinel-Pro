# Threat Model — CyberShield Sentinel Pro (v1.4.0-SECURITY-PREVIEW)

## Protected Assets
Executables (`CyberShield-Sentinel-Pro.exe`, `CyberShield-Agent.exe`, `CyberShield-Console.exe`), security rules, policy profiles, hardware baselines, router config evidence, firmware evidence, SQLite DB, `event_enrichments`, auth records, mTLS certs, signing keys, offline updates, Evidence Vault attachments, and backup archives.

| Risk Category | Trust Boundary | Defensive Controls | Residual Risk |
|---|---|---|---|
| Unauthorized standard user | OS user / ACL | Least-privilege default, RBAC (5 roles), authenticated loopback IPC | Shared interactive account |
| Compromised ordinary app | Process boundary | Loopback token + ±60s nonce replay guard, DPAPI keys (Level B) | Same-user memory inspection |
| Malicious file input (XML/JSON/CSV/ZIP/IMG) | Importer boundary | XXE guard, JSON depth cap, control-char strip, CSV formula escaping, extension/size allowlist, zip-bomb/traversal check | Novel parser bugs |
| Lost or stolen endpoint | Physical | AES-256-GCM encrypted backups, DPAPI key binding | Plaintext SQLite unless OS full-disk encryption (BitLocker/LUKS) enabled |
| Unauthorized admin action | Role / approval | 5 roles, offline RFC 6238 TOTP, rate-limit lockout, dual-control (`requester != approver`), HMAC audit chain | Single-admin standalone mode |
| Compromised endpoint admin | Host boundary | Independent signed evidence checkpoints (offline media / mTLS console) | Full admin can rewrite local files & keys |
| Untrusted update | Update boundary | Ed25519 manifest signature, SHA-256 payloads, downgrade & traversal rejection | Compromised publisher signing key |
| Historical evidence rollback | Storage boundary | Immutable Stage A + append-only `event_enrichments` + independent signed checkpoints | Undetectable without off-host checkpoint |
| Ransomware / DB corruption | Disk boundary | Online SQLite backup, AES-256-GCM encrypted offline backup, SHA-256 verification | Host-only backups without offline copy |
| Resource exhaustion | Queue/worker | Bounded queues, overflow gap alerts, max file sizes, thread connection cleanup | Extreme sustained DoS |
