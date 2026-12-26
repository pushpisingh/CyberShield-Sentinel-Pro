# Stage A / Stage B Event Integrity Acceptance (v1.3.0-RC3)

- **Stage A (`security_events`)**: Immutable once inserted; HMAC-SHA256 hash chain verified by `db.verify_event_chain()`.
- **Stage B (`event_enrichments`)**: Append-only table referencing `event_uuid` via foreign key; independently HMAC-SHA256 hash-chained and verified by `TwoStageEventPipeline.verify_enrichment_chain()`.
- **Combined Investigation View**: `get_enriched_event(event_uuid)` returns original Stage A observation + ordered enrichment history without mutating historical evidence.
- **Verified Cases:** Single enrichment, device removed before enrichment (`partial_removed`), tamper detection on `event_enrichments` (`Hash mismatch`), and immutable Stage A verification after enrichment.
- **Legacy v1.3.0 Compatibility:** Databases created before RC2 continue to open cleanly via idempotent `CREATE TABLE IF NOT EXISTS event_enrichments`; previously mutated rows remain flagged honestly if their historical hash no longer matches rather than being silently rewritten.
