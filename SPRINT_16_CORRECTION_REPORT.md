# Sprint 16 Correction Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC8

- **Transition:** `1.4.0-SECURITY-RC7` → **`1.4.0-SECURITY-RC8`**
- **RC7 Baseline Source ZIP SHA-256 Verified:** `9232a7d6b759b0a48522171bbb7990ec3bfdd2a4e20806ec1bf55186b41a848d` (`match=True`)
- **Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC7_before_sprint16.zip` (`280` files, `476,858` bytes, exact same SHA-256)
- **External Review Package (`CyberShield_RC7_Review.zip`):** extracted verbatim to `D:\ecomlisting\independent_rc7\` (outside project directory, immutable, excluded from release ZIPs). All 7 hashes in `TEST_SHA256.txt` verified `match=True` after edits.
- **Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351`, Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64, Python `3.14.11`, PySide6 `6.12.1`, PyInstaller `6.22.3`).

## Separate Test Suite Execution Results

| Suite | Command | Total | Passed | Failed | Skipped | Warnings | Duration |
|---|---|---:|---:|---:|---:|---:|---:|
| **Baseline `independent_rc7` (all, RC7)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc7 -v` | 30 | 24 | 6* | 0 | 0 | ~35 s |
| **Baseline `independent_rc7/adapted` (RC7)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc7\adapted -v` | 26 | 26 | 0 | 0 | 0 | 18.93 s |
| **Baseline `test_rc7_followup.py` (RC7)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc7 -p test_rc7_followup.py -v` | 4 | 0 | 4 | 0 | 0 | 3.73 s |
| **Post-Fix `independent_rc7/adapted` (RC8)** | *(same command, immutable)* | **26** | **26** | **0** | **0** | **0** | 18.92 s |
| **Post-Fix `test_rc7_followup.py` (RC8)** | *(same command, immutable)* | **4** | **4** | **0** | **0** | **0** | 2.79 s |
| **Final Clean Single-Pass Project Pytest (RC8)** | `pytest tests -q -W error::ResourceWarning --cov=cybershield --cov-report=json:build/sprint16/final_cov.json --junitxml=regression.xml --tb=short` | **154** | **154** | **0** | **0** | **0** | 236.04 s |

*\*The 2 old patch-hook incompatibilities (`test_scan_overlaps_removal`, `test_negative_scan_overlaps_reconnect`) are tracked separately from functional bugs; `adapted/` verifies all 26 earlier tests passing `26/26`, and `tests/test_sprint15_state_and_evidence.py` repeats both pre-transaction overlap scenarios `20/20` each.*

## Before vs After — `F24` through `F27`

| Finding | Changed File(s) | RC7 Baseline Observed | RC8 Fix & Measured After | Verification |
|---|---|---|---|---|
| **F24** Explicit non-USB block device | `linux/device_listener.py`, `event_origin.py` | `translate_udev_event` dropped `ID_BUS`; `nvme0n1` returned `'USB flash drive'` | Preserved `ID_BUS`, `DEVTYPE`, `ID_TYPE`, flash-media flags, and parent metadata. Rejects partitions, child USB interfaces, NVMe/SATA/loop/virtio/unknown-bus block devices; preserves card readers & USB disks | `test_rc7_followup::test_explicit_non_usb_block` (`PASS`), `test_f24_linux_block_transport_partitions_and_windows_interface_paths` |
| **F25** Omitted `persisted` flag | `acceptance_wizard.py` | Default `persisted=True` yielded `PHYSICAL_PASS` when omitted | Changed default to `persisted: Optional[bool] = None`; physical mode requires strict `persisted is True` on both halves while synthetic workflows keep `persisted=None` convenient. Added separate `automatic_receipt_verified` and `operator_confirmed` fields | `test_rc7_followup::test_omitted_persistence` (`PASS`), `test_f25_omitted_persistence_rejected_in_physical_and_allowed_in_synthetic` |
| **F26** Unrelated session linkage | `database/consistency.py`, `services/agent.py`, `acceptance_wizard.py` | `verify_linked_records()` accepted DEV-A events paired with DEV-B's closed session (`True`) | Added backward-compatible `event_session_links` table (zero mutation to signed `security_events` rows; **both HMAC chains intact**). `verify_linked_records()` enforces action order, run ID, device UUID, endpoint ID, closed session, and `event_session_links` cross-check | `test_rc7_followup::test_unrelated_session` (`PASS`), `test_f26_event_session_links_positive_and_negative_via_agent` |
| **F27** Resume after agent replacement | `agent_main.py`, `acceptance_wizard.py` | `acceptance_resume` returned `ok=True, acceptance=None` when controller was absent | Added `_restore_acceptance_controller()` restoring saved unfinished run under matching `endpoint_id`, checking corrupt JSON, missing run, completed run, and `reconcile_with_db()`. Preserves exact `test_run_uuid`, counters & cycle IDs; never silently starts a fresh run | `test_rc7_followup::test_resume_after_agent_replacement` (`PASS`), `test_f27_two_process_agent_replacement_recovers_run_via_ipc`, `test_f27_negative_restore_cases`, and live compiled `CyberShield-Agent.exe` restart test |

### Fixture Adjustments in Pre-Existing Tests
*(Required strictly because `F25` now demands explicit `persisted=True` in physical mode.)*
- `tests/test_rc4_monitoring.py`, `tests/test_sprint11_production_integration.py`, `tests/test_sprint12_canonical_identity.py`, `tests/test_sprint13_origin_and_acceptance.py`, `tests/test_sprint14_reliability.py`, `tests/test_sprint15_state_and_evidence.py`: added explicit `persisted=True` on physical-mode fixture calls.
- `tests/test_sprint16_evidence_and_recovery.py`: closed subprocess pipes (`DEVNULL`) to eliminate 4 `ResourceWarning`s and used a fresh file for `RUN_ALREADY_COMPLETE`.
- `D:\ecomlisting\independent_rc7\`: **zero modifications**.

## Operator Experience — Responsive TopBar & Unified Collector Coverage
- **Before (RC7 reproduced offscreen):** `1366×768` **`intersects=True`** (`search=(151,15,290,28)` vs `endpoint=(285,6,123,46)`), `1920×1080` **`intersects=True`**, `topbar_min_w=2636 px`.
- **After (RC8 two-row responsive TopBar in `main_window.py`):** **Zero overlaps** across dark & light themes and `1366×768` (100%), `1920×1080` (100%), and `1366×768` (125% / `1100×680`): `ov_se=False, ov_es=False, ov_sc=False`, `topbar_min_w=1612 px`.
- **Unified Coverage:** `lbl_collector_coverage` and Dashboard `Monitoring Coverage` card now derive active/unavailable collector counts, percentage, and last scan time from the **exact same** `agent_health` row for `self.cfg.endpoint_name`, with tooltips listing names & `"No data"` when empty. Scan status (`badge_status`) remains distinct.

## Raw Coverage (`build/sprint16/final_cov.json`)
- **Overall (no exclusions):** **`84.10%`** (`7,686 / 9,139` statements, `1,453` missing, **`37 / 109`** files at `100%`).
- `identity.py`: `97.92%` | `network/inventory.py`: `97.37%` | `consistency.py`: `95.24%` | `event_origin.py`: `94.90%` | `session_manager.py`: `94.68%` | `agent.py`: `91.82%` | `two_stage_pipeline.py`: `89.91%` | `hardware/inventory.py`: `88.89%` | `event_dispatcher.py`: `87.72%` | `acceptance_wizard.py`: `83.95%` | `linux/device_listener.py`: `45.63%` | `windows/device_listener.py`: `35.50%`.

## Synthetic Production Benchmark (`build/sprint16/benchmark_1000.json`)
- `1,000` submitted | `1,000` accepted | `0` deduplicated | `0` dropped
- `1,000` persisted events | `500` enrichments | `500 / 500` closed sessions | `64` alerts
- `event_chain_ok: true` | `enrichment_chain_ok: true`
- `39.63 s` (`25.2 obs/sec` while running concurrently with pytest & PyInstaller) | **`32.79 MB` RSS** *(separate from live events)*.

## Compiled `1.4.0-SECURITY-RC8` Windows Validation (Unicode Path `build/RC8 Smoke/Äöü CyberShield/`)
- **`CyberShield-Agent.exe` (`30.20 s` endurance):** `avg_rss_mb: 45.09 MB` (`peak: 45.33 MB`, `growth: -0.29 MB`), `avg_cpu_pct: 1.95%` (`peak: 5.6%`; includes startup scan), `12` threads, `230` handles, `0` exits, `6/6` IPC OK, `native_monitoring_registered_waiting_first_event`, `1` checkpoint, `64` security events.
- **`CyberShield-Sentinel-Pro.exe`:** `alive: true`, `startup_s: 4.97 s`, **`rss_mb: 97.43 MB`**, **`user_tables: 54`** (`+1` `event_session_links`).
- **`CyberShield-Console.exe` (port `18450`):** `alive: true`, `tls_port_open: true`, **`rss_mb: 46.57 MB`**, empty stderr.
- **Two-Instance Compiled Agent Restart Recovery (`smoke_rc8.json`):** `a1_started_paused: true`, `run_id: afb305b2-97bb-4d25-91b1-414fc0a23537`, **`a2_resume_ok: true`**, **`a2_restored: true`**, **`a2_same_run_id: true`**, `launcher_detected_agent: true`, `a2_stopped_ok: true`.

## Signing Tier & Pending Gates
- Manifests are **development Ed25519 manifests** (zero private keys shipped; not Authenticode/GPG signed).
- **Still pending (release candidate status maintained):** Operator-confirmed 20-cycle physical USB acceptance + negative control (`G2`), live Windows Service install/reboot (`G8`), interactive visual desktop review (`G11`), live Linux `pyudev`/`systemd` (`G12`), 1h/8h/24h endurance runs & steady-state idle CPU `<1%` audit, production signing certificates, installer compilers (`ISCC.exe`/`makensis.exe`/`dpkg-deb`), Python `3.14.11` `SQLCipher`, elevated TPM 2.0 (`LEVEL_A`), and live vendor router drivers.
