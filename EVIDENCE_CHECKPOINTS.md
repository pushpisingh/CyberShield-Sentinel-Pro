# Independent Evidence Checkpoints — v1.4.0-SECURITY-PREVIEW

## Purpose
Local hash chains alone cannot detect database rollback if an attacker replaces the SQLite file with an older valid snapshot. `cybershield/security/checkpoints.py` produces independently signed Ed25519 checkpoint envelopes that can be stored locally, exported to offline removable media, or retained by the optional centralized mTLS console.

## Checkpoint Payload Contents
`create_evidence_checkpoint()` captures and canonically serializes:
- `endpoint_id`
- `checkpoint_seq` (monotonic sequence number)
- `storage_mode` (`local`, removable media, or console)
- `event_count` (`security_events` row count)
- `enrichment_count` (`event_enrichments` row count when table exists)
- `last_event_id` and `last_event_hash`
- `event_integrity_ok` (result of `db.verify_event_chain()`)
- `active_baseline_version`
- `app_version` (`1.4.0-SECURITY-PREVIEW`)
- `created_at` (UTC ISO timestamp)

The canonical JSON payload is signed with Ed25519 (`sign_payload`) and stored as `{"checkpoint": ..., "signature": ...}`.

## Rollback Verification
`verify_checkpoint_against_db(db, envelope, trusted_public_pem)`:
1. Rejects malformed envelopes or invalid Ed25519 signatures (`VERIFICATION_FAILED`).
2. Compares current `security_events` count against `checkpoint.event_count`.
3. Flags `VERIFICATION_FAILED` (`Possible rollback detected`) if current count is lower than the checkpointed minimum.
4. Returns `VERIFIED` along with an explicit limitation statement.

## Verification & Known Limitation
- Verified in `tests/test_sprint8_security_hardening.py` (`test_evidence_checkpoint_detects_event_rollback`).
- **Residual risk:** A checkpoint stored solely on the same endpoint cannot prevent rollback by a compromised administrator who has write access to both the SQLite database and the checkpoint file. For stronger assurance, export checkpoints to offline read-only media or an independent central console.
