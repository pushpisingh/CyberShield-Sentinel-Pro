# Application Integrity (v1.4.0-SECURITY-PREVIEW)

Module: `cybershield/security/app_integrity.py`.
- `create_signed_manifest()` produces an Ed25519-signed manifest covering product ID, version, build ID, platform, publisher, relative paths, file sizes, and SHA-256 digests.
- `verify_application_integrity()` verifies signature, path containment, sizes, and digests without deleting modified files.
- Clearly documents that local self-verification cannot stop a fully compromised OS administrator controlling both files and trust anchor.
