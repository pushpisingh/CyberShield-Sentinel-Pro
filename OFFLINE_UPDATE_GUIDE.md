# Offline Update Manager Guide (v1.3.0)

Module: `cybershield/security/offline_updater.py`.
- Supported categories: `application_update`, `security_policy_update`, `manufacturer_reference_update`, `vendor_database_update`, `router_adapter_update`, `firmware_manifest_update`.
- Every update `.zip` must contain `manifest.json` + Ed25519 `manifest.sig`.
- Verifies publisher signature, payload SHA-256 checksums, blocks `../` path traversal, and rejects downgrades.
- Zero internet downloads; never bundles signing private keys.
