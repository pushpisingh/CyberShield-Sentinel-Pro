# Sprint 17 Correction Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC9

- **Transition:** `1.4.0-SECURITY-RC8` → **`1.4.0-SECURITY-RC9`**
- **RC8 Source ZIP SHA-256 Verified:** `c723a131e14550d69a65835268e3ba87252f2118eba37596dd1b5c472148f4f2` (`match=True`)
- **Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC8_before_sprint17.zip` (`283` files, `492,238` bytes, identical SHA-256)
- **External Review Package (`CyberShield_RC8_Review.zip`):** extracted verbatim to `D:\ecomlisting\independent_rc8\` (immutable, outside project & release ZIPs). All 5 SHA-256 entries in `TEST_SHA256.txt` verified `match=True`.
- **Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351`, Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64, Python `3.14.11`, PySide6 `6.12.1`, PyInstaller `6.22.3`).

## Separate Test Suite Execution Results

| Suite | Command | Total | Passed | Failed | Skipped | Warnings | Duration |
|---|---|---:|---:|---:|---:|---:|---:|
| **Baseline `independent_rc8/adapted` (RC8)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc8\adapted -v` | 30 | 30 | 0 | 0 | 0 | 22.69 s |
| **Baseline `test_rc8_followup.py` (RC8)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc8 -p test_rc8_followup.py -v` | 5 | 2 | 3 | 0 | 0 | 3.47 s |
| **Post-Fix `independent_rc8/adapted` (RC9)** | *(same command, immutable)* | **30** | **30** | **0** | **0** | **0** | 21.37 s |
| **Post-Fix `test_rc8_followup.py` (RC9)** | *(same command, immutable)* | **5** | **5** | **0** | **0** | **0** | 3.58 s |
| **Final Clean Single-Pass Project Pytest (RC9)** | `pytest tests -q -W error::ResourceWarning --cov=cybershield --cov-report=json:build/sprint17/final_cov.json --junitxml=regression.xml --tb=short` | **157** | **157** | **0** | **0** | **0** | 204.02 s |

## Before vs After — `F28` through `F30`

| Finding | Changed File(s) | RC8 Baseline Observed | RC9 Fix & Measured After | Verification |
|---|---|---|---|---|
| **F28** Missing link still gave automatic credit | `acceptance_wizard.py`, `services/agent.py`, `database/consistency.py` | Suppressed `record_event_session_link` still returned `automatic_receipt_verified=True` | `agent.py` passes `db=self.db` to `record_observation()`; removal verifies committed events, closed matching session, ordered `event_session_links`, device, endpoint, run & cycle BEFORE incrementing `cycles_completed` or setting `PHYSICAL_PASS`. Handles DB read errors cleanly | `test_rc8_followup::test_missing_link_must_prevent_credit` (`PASS`), `test_f28_missing_link_db_error_and_positive_control` |
| **F29** Missing `test_run_uuid` still verified | `acceptance_wizard.py`, `database/consistency.py` | Stripping both `test_run_uuid` values still returned `verify_linked_records()['ok']==True` | Requires both `test_run_uuid` values nonblank, identical, and matching an active or archived run (`missing_run_id` / `run_mismatch` / `unknown_run_id`). Added backward-compatible nullable `test_run_uuid` & `cycle_uuid` columns to `event_session_links` without modifying signed `security_events` rows | `test_rc8_followup::test_missing_run_ids` (`PASS`), `test_f29_run_id_binding_archived_runs_and_legacy_table_migration` |
| **F30** USB optical drive misclassified as flash drive | `linux/device_listener.py`, `event_origin.py` | `ID_BUS=usb, ID_TYPE=cd, ID_CDROM=1, DEVTYPE=disk` returned `'USB flash drive'` | Preserved `ID_CDROM`, `ID_CDROM_DVD`, `ID_CDROM_BD`, `ID_CDROM_MEDIA`, `ID_DRIVE_OPTICAL` in Linux translator. Explicit optical evidence takes priority over generic USB block classification (`resolve_acceptance_category` → `None`; kept in inventory/logs) | `test_rc8_followup::test_optical_drive` (`PASS`), `test_f30_optical_drive_and_block_categories` |

## 5× Alternating Idle Windows HDD Benchmark (`build/sprint17/alternating_benchmark_5x.json`)
*(Host idle — no concurrent builds, pytest, or backup jobs; `1,000` observations per run; `1,000` persisted events, `500` enrichments, `500/500` closed sessions, `64` alerts, `0` drops, both HMAC chains valid on every run.)*

| Version | Runs | Median obs/sec | Min obs/sec | Max obs/sec | Median elapsed | Median RSS | Drops | All Chains OK |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **RC8** | 5 | **43.0** | 34.6 | 44.5 | 23.23 s | 32.51 MB | 0 | `true` |
| **RC9** | 5 | **37.2** | 36.4 | 45.3 | 26.92 s | 32.62 MB | 0 | `true` |

*Ranges heavily overlap (RC9 beat RC8 in Runs 1 & 4); variance reflects mechanical HDD seek jitter on Core i3-4030U. Zero evidence checks were removed.*

## Offscreen `1366×768` Window Geometry Diagnostic
- Actual window stays at `1366×768` (`geom=(2, 2, 1366, 768)`), and all Row 1/Row 2 `TopBar` widgets remain non-overlapping.
- Under offscreen bitmap fallback font metrics (~15 px/char), `TopBar.minimumSizeHint()` reports `1612×63` (`BrandSub=616 px`) and `MainWindow.minimumSizeHint()` reports `2247×660`. Live interactive desktop verification with Windows Segoe UI (`G11`) remains pending.

## Raw Coverage (`build/sprint17/final_cov.json`)
- **Overall (no exclusions):** **`84.13%`** (`7,722 / 9,179` statements, `1,457` missing, **`37 / 109`** files at `100%`).
- `identity.py`: `97.92%` | `network/inventory.py`: `97.37%` | `consistency.py`: `96.67%` | `event_origin.py`: `95.10%` | `session_manager.py`: `94.68%` | `agent.py`: `91.82%` | `event_dispatcher.py`: `89.47%` | `two_stage_pipeline.py`: `89.04%` | `hardware/inventory.py`: `88.89%` | `acceptance_wizard.py`: `84.03%` | `linux/device_listener.py`: `45.63%` | `windows/device_listener.py`: `35.50%`.

## Compiled `1.4.0-SECURITY-RC9` Windows Validation (Unicode Path `build/RC9 Smoke/Äöü CyberShield/`)
- **`CyberShield-Agent.exe` (`30.22 s` endurance):** `avg_rss_mb: 45.49 MB` (`peak: 45.57 MB`, `growth: -0.10 MB`), `avg_cpu_pct: 1.6%` (`peak: 6.2%`), `12` threads, `230` handles, `0` exits, `6/6` IPC OK, `native_monitoring_registered_waiting_first_event`, `1` checkpoint, `64` security events.
- **`CyberShield-Sentinel-Pro.exe`:** `alive: true`, `startup_s: 3.43 s`, **`rss_mb: 97.71 MB`**, **`user_tables: 54`**.
- **`CyberShield-Console.exe` (port `18451`):** `alive: true`, `tls_port_open: true`, **`rss_mb: 46.51 MB`**, empty stderr.
- **Two-Instance Compiled Agent Restart Recovery (`smoke_rc9.json`):** `a1_started_paused: true`, `run_id: c87753d7-57fe-4382-bb8b-8cdce28c1267`, **`a2_resume_ok: true`**, **`a2_restored: true`**, **`a2_same_run_id: true`**, `launcher_detected_agent: true`, `a2_stopped_ok: true`.

## Signing Tier & Pending Pilot Gates
- Manifests are **development Ed25519 manifests** (no private keys shipped; not Authenticode/GPG signed).
- See `WINDOWS_PILOT_CHECKLIST.md` for operator-driven 20-cycle physical USB testing (`G2`).
- **Pending (RC designation maintained):** `G2` 20-cycle operator USB + negative control, `G8` live Windows Service install/logout/reboot, `G11` interactive desktop review, `G12` native Linux `pyudev`/`systemd`, 1h/8h/24h endurance & idle CPU `<1%` audit, production signing certificates, installer compilers (`ISCC.exe`/`makensis.exe`/`dpkg-deb`), Python `3.14.11` `SQLCipher`, elevated TPM 2.0 (`LEVEL_A`), and live vendor router drivers.
