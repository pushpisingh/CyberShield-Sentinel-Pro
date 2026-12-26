# Security Architecture & Trust Boundaries (v1.4.0-SECURITY-PREVIEW)

- **Defense in Depth:** Read-only OS collection, strict input guards, secret redaction before persistence, immutable Stage A events, append-only HMAC-chained `event_enrichments`, Ed25519-signed baselines/policies/manifests/checkpoints, AES-256-GCM backups, and mandatory mTLS for optional LAN console.
- **Zero Custom Crypto:** Exclusively uses established `cryptography` primitives (`Ed25519`, `AESGCM`, `ECDSA P-256`), Python `hashlib`/`hmac` (`PBKDF2-HMAC-SHA256`, `HMAC-SHA256`, RFC 6238 `TOTP`), and Windows DPAPI (`win32crypt`).
- **Transparency:** Never hides processes, never deletes user evidence automatically, never uses universal backdoors, never claims unbreakable security against a full OS administrator.
