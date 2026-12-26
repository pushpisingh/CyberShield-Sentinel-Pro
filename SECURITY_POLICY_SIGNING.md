# Security Policy Signing & Authentication Security (v1.4.0-SECURITY-PREVIEW)

- **Policy Signing:** `cybershield/security/policy_signing.py` signs policy packages with Ed25519, validates schema version, content SHA-256 digest, and rejects version downgrades.
- **Admin Auth (`cybershield/security/admin_auth.py`):** 5 roles (`System Administrator`, `Security Administrator`, `Security Analyst`, `Read-Only Auditor`, `Maintenance Operator`), offline **RFC 6238 TOTP**, session expiry, failed-login rate-limit lockout, and one-time recovery codes (zero backdoors).
- **Dual Control (`cybershield/security/dual_control.py`):** Optional two-person approval enforcing `requester != approver`, expiration checks, and HMAC audit logging.
