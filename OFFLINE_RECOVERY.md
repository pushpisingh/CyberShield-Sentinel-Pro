# Independent Evidence Checkpoints & Offline Recovery (v1.4.0-SECURITY-PREVIEW)

- **Checkpoints (`cybershield/security/checkpoints.py`):** Ed25519-signed snapshots capturing endpoint ID, seq #, event count, enrichment count, last event hash, baseline version, app version, and integrity status. Detects event count rollback against off-host/removable copies.
- **Recovery Workflows:**
  - *Lost admin password:* one-time PBKDF2-hashed recovery codes (zero backdoors).
  - *Damaged DB / ransomware:* restore from AES-256-GCM encrypted backup or SHA-256-verified SQLite backup.
  - *Invalid policy/update:* reject package and preserve last-known-trusted policy/version.
  - *Corrupted app files:* reinstall verified release bundle without deleting user evidence directory.
