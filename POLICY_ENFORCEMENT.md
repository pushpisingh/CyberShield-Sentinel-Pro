# Signed Security Policy Enforcement — v1.4.0-SECURITY-RC1

## Architecture
- **Signing & validation:** `sign_policy_package()` / `verify_policy_package()` in `cybershield/security/policy_signing.py` (Ed25519 signature, schema version `1`, SHA-256 content digest, monotonic version downgrade rejection).
- **Persistent activation store:** `SignedPolicyStore` backed by SQLite table `signed_policy_history`.
- **Policy profiles:** All 10 reusable profiles (`PolicyProfileManager`) and all **72 declarative security rules** remain preserved intact.

## Safe Failure Guarantee
When an imported policy fails signature verification, schema check, digest check, or downgrade protection:
1. A `rejected` row is recorded in `signed_policy_history` with the exact failure reason.
2. A `policy_rejected` event is written to the HMAC-chained `administrative_audit` table.
3. The **last known trusted active policy remains active and untouched** (`test_signed_policy_store_preserves_trusted_policy_on_rejection`, `test_signed_policy_store_rejects_downgrade_and_schema_mismatch`).

## GUI & Runtime Integration
- Accessible inside **Module 20 (`System Health`) → Tab 6 (`Policy Authenticity`)** with backend permission `sign_policies` / `edit_policies`.
- Active policy version is embedded inside every signed `evidence_checkpoints` record and reported by the background agent IPC (`policy_status`).
