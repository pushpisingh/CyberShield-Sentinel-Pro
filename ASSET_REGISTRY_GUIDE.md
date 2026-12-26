# Enterprise Asset Registry Guide (v1.3.0)

Module: `cybershield/assets/registry.py` (`enterprise_assets` table).
- **Lifecycle states:** `Purchased`, `In inventory`, `Assigned`, `In operation`, `Under maintenance`, `Under investigation`, `Retired`, `Disposed`.
- **Ownership history:** Appends timestamped owner/department transfers cleanly without overwriting history.
- **CSV I/O:** Formula-injection-safe export & duplicate-skipping import.
- **QR payloads:** `qr_label_payload()` outputs non-sensitive internal identifiers only (`cs_id`, `tag`, `type`, `dept`) — never credentials or serial numbers.
