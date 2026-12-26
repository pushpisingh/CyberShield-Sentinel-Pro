# Independent Evidence Storage Report — v1.4.0-SECURITY-RC2

## Implemented & Verified Modes
1. **Local checkpoint (`storage_mode: local`):** Created automatically on `CyberShield-Agent.exe` startup and on demand from Module 20 Tab 7. Explicitly labeled `local` (cannot alone prevent rollback by an administrator with full access to both DB and checkpoint storage).
2. **Removable offline media export (`storage_mode: external_media`):** Writes Ed25519-signed checkpoint JSON to administrator-chosen external path; `verify_checkpoint_against_db()` sets `independent_external: true` and detects deleted/rolled-back events.
3. **Central mTLS management console (`POST /api/v1/checkpoint`):** Accepts authenticated checkpoint submissions bound to enrolled peer certificate CN == `endpoint_id` (`console_main.py`, verified in `test_console_server_enforces_peer_cn_and_tracks_rejections`).

## Honest Limitation
Until an administrator explicitly exports checkpoints to offline removable media or enrolls an independent mTLS management console, rollback assurance remains **local only**.
