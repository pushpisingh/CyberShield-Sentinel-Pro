# Trust Boundaries (v1.4.0-SECURITY-PREVIEW)

1. **OS Hardware / External Device → Collector:** All device names, serials, VID/PIDs, and neighbor tables are untrusted strings.
2. **External Config/Evidence Files → Importer/Vault:** Validated for type, size, XXE, JSON depth, ZIP traversal, and secret redaction prior to storage.
3. **GUI ↔ Background Agent:** Authenticated loopback IPC (`127.0.0.1`) with bearer token, ±60 s timestamp freshness, and nonce replay prevention.
4. **Endpoint Agent ↔ Central Console:** Mandatory mutual TLS (`CERT_REQUIRED`), internal ECDSA CA, explicit enrollment & revocation.
5. **Local DB ↔ Independent Checkpoint:** Off-host/removable Ed25519-signed checkpoints detect rollback when stored separately from the endpoint.
