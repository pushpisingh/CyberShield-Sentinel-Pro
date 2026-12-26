# Sprint 18 Windows Pilot Acceptance Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC10

- **Transition:** `1.4.0-SECURITY-RC9` → **`1.4.0-SECURITY-RC10`**
- **RC9 Baseline Source ZIP SHA-256 Verified:** `a5887f1140c81d3dfd40139e7894277c9095de639c554c4dd0a4572f4c868244` (`match=True`)
- **Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC9_before_sprint18.zip` (`287` files, `504,192` bytes, identical SHA-256)
- **External Review Package (`CyberShield_RC9_Review.zip`):** extracted verbatim to `D:\ecomlisting\independent_rc9\` (immutable, outside project & release ZIPs). All 6 entries in `ALL_TEST_SHA256.txt` verified `match=True`.
- **Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351`, Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64, Python `3.14.11`, PySide6 `6.12.1`, PyInstaller `6.22.3`).

## Separate Test Suite Execution Results

| Suite | Command | Total | Passed | Failed | Skipped | Warnings | Duration |
|---|---|---:|---:|---:|---:|---:|---:|
| **Baseline `independent_rc9/adapted` (RC9)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc9\adapted -v` | 30 | 30 | 0 | 0 | 0 | 23.90 s |
| **Baseline `test_rc8_followup.py` (RC9)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc9 -p test_rc8_followup.py -v` | 5 | 5 | 0 | 0 | 0 | 4.07 s |
| **Baseline `test_rc9_followup.py` (RC9)** | `python -B -W error::ResourceWarning -m unittest discover -s ..\independent_rc9 -p test_rc9_followup.py -v` | 5 | 1 | 4 | 0 | 0 | 4.09 s |
| **Post-Fix `independent_rc9/adapted` (RC10)** | *(same command, immutable)* | **30** | **30** | **0** | **0** | **0** | 20.19 s |
| **Post-Fix `test_rc8_followup.py` (RC10)** | *(same command, immutable)* | **5** | **5** | **0** | **0** | **0** | 3.48 s |
| **Post-Fix `test_rc9_followup.py` (RC10)** | *(same command, immutable)* | **5** | **5** | **0** | **0** | **0** | 3.71 s |
| **Final Clean Single-Pass Project Pytest (RC10)** | `pytest tests -q -W error::ResourceWarning --cov=cybershield --cov-report=json:build/sprint18/final_cov.json --junitxml=regression.xml --tb=short` | **160** | **160** | **0** | **0** | **0** | 211.39 s |

## Before vs After — `F31` through `F34`

| Finding | Changed File(s) | RC9 Baseline Observed | RC10 Fix & Measured After | Verification |
|---|---|---|---|---|
| **F31** Link write error suppressed | `database/consistency.py`, `hardware/acceptance_wizard.py` | Suppressed `OperationalError` still yielded `automatic_receipt_verified=True` & `cycles_completed=1` | `update_event_link_run_cycle()` runs inside `BEGIN IMMEDIATE` checking exact 2 distinct IDs, existing rows & ownership conflicts, rolling back both on any failure. `acceptance_wizard.py` fails closed and re-verifies final binding BEFORE awarding credit | `test_rc9_followup::test_link_write_error` (`PASS`), `test_f31_second_write_rollback_ownership_conflict_and_idempotent_retry` |
| **F32** Archived pair without link binding | `hardware/acceptance_wizard.py` | NULLing `test_run_uuid` & `cycle_uuid` on `event_session_links` still returned `verify_linked_records()['ok']==True` | `verify_linked_records()` defaults to `require_bound_run_cycle=True`, strictly requiring nonblank matching `test_run_uuid` & `cycle_uuid` on BOTH persisted links (initial pre-stamp check uses `require_bound_run_cycle=False`) | `test_rc9_followup::test_archived_pair_without_binding` (`PASS`), `test_f32_archived_pair_positive_and_negative_binding` |
| **F33** Physical credit without DB verifier | `hardware/acceptance_wizard.py` | Direct `record_observation(..., db=None)` awarded `automatic_receipt_verified=True` | Physical mode strictly rejects `db is None` with `DB_VERIFICATION_REQUIRED`, `0` credit, `status='INCOMPLETE'`, `automatic_receipt_verified=False`. Project tests expecting `PHYSICAL_PASS` now use temporary committed SQLite rows & links | `test_rc9_followup::test_no_database` (`PASS`), `test_f33_and_f34_no_db_and_mixed_sequence_keeps_physical_run_open` |
| **F34** Synthetic pair exhausted physical target | `hardware/acceptance_wizard.py` | Synthetic pair in physical mode incremented `cycles_completed=1` and closed run | Non-qualifying pairs (synthetic/non-physical/unverified) in physical mode award **`0` credit**, reset `awaiting_action='insert'`, preserve observation/reason, and keep the operator run open for valid pairs. Synthetic-only mode remains intact | `test_rc9_followup::test_synthetic_does_not_exhaust_physical_target` (`PASS`), `test_f33_and_f34_no_db_and_mixed_sequence_keeps_physical_run_open` |

### Fixture Adjustments in Pre-Existing Tests
*(Required strictly by `F33` DB-verification requirement & `F34` non-exhaustion.)*
- `tests/test_sprint11_production_integration.py`, `tests/test_sprint12_canonical_identity.py`, `tests/test_sprint13_origin_and_acceptance.py`, `tests/test_sprint14_reliability.py`: seeded temporary committed SQLite `security_events`, `device_sessions`, and `event_session_links` rows where `PHYSICAL_PASS` is expected; split `ms1` (missing session) and `ok3`/`ok4` clean pair into separate runs.
- `tests/test_sprint15_state_and_evidence.py`: updated forged-receipt assertion to verify `cycles_completed == 0`, `status != 'PHYSICAL_PASS'`, and `automatic_receipt_verified is False`.
- `D:\ecomlisting\independent_rc9\`: **zero modifications**.

## Raw Coverage (`build/sprint18/final_cov.json`)
- **Overall (no exclusions):** **`84.06%`** (`7,760 / 9,231` statements, `1,471` missing, **`37 / 109`** files at `100%`).
- `identity.py`: `97.92%` | `network/inventory.py`: `97.37%` | `event_origin.py`: `95.10%` | `session_manager.py`: `94.68%` | `agent.py`: `91.82%` | `consistency.py`: `91.49%` | `two_stage_pipeline.py`: `89.04%` | `hardware/inventory.py`: `88.89%` | `event_dispatcher.py`: `87.72%` | `acceptance_wizard.py`: `83.33%` | `linux/device_listener.py`: `45.63%` | `windows/device_listener.py`: `35.50%`.

## Synthetic Benchmark (`build/sprint18/benchmark_1000.json`)
- `1,000` submitted | `1,000` accepted | `0` deduplicated | `0` dropped
- `1,000` persisted events | `500` enrichments | `500 / 500` closed sessions | `64` alerts
- `event_chain_ok: true` | `enrichment_chain_ok: true`
- `35.94 s` (`27.8 obs/sec` while running concurrently with pytest & PyInstaller) | **`32.38 MB` RSS** *(separate from live events)*.

## Compiled `1.4.0-SECURITY-RC10` Windows Validation (Unicode Path `build/RC10 Smoke/Äöü CyberShield/`)
- **`CyberShield-Agent.exe` (`30.18 s` endurance, `build/sprint18/agent_endurance.json`):** `avg_rss_mb: 45.18 MB` (`peak: 45.46 MB`, `growth: -0.34 MB`), `avg_cpu_pct: 1.23%` (`peak: 4.0%`), `12` threads, `230` handles, `0` exits, `6/6` IPC OK, `native_monitoring_registered_waiting_first_event`, `1` checkpoint, `64` security events.
- **`CyberShield-Sentinel-Pro.exe`:** `alive: true`, `startup_s: 4.6 s`, **`rss_mb: 97.58 MB`**, **`user_tables: 54`**.
- **`CyberShield-Console.exe` (port `18452`):** `alive: true`, `tls_port_open: true`, **`rss_mb: 46.29 MB`**, empty stderr.
- **Two-Instance Compiled Agent Restart Recovery (`smoke_rc10.json`):** `a1_started_paused: true`, `run_id: d44b2fe0-dfb5-4cdf-b726-2fc8ae47caf5`, **`a2_resume_ok: true`**, **`a2_restored: true`**, **`a2_same_run_id: true`**, `launcher_detected_agent: true`, `a2_stopped_ok: true`.

## Explicit Windows Pilot Decision
**Decision: `READY_FOR_CONTROLLED_WINDOWS_PILOT_EXECUTION` — `GENERAL_AVAILABILITY: HOLD`**

- **Automated Software Readiness:** **PASS** (`40 / 40` immutable `independent_rc9` checks, `160 / 160` single-pass pytest tests with `0` warnings, `1,000`-obs benchmark with `0` drops and both HMAC chains OK, compiled Unicode-path smoke + cross-restart recovery OK).
- **Pending Human / Operational Gates (cannot be simulated):**
  1. `G2`: 20-cycle operator-confirmed physical USB drive test + negative-control peripheral + mid-run restart using `WINDOWS_PILOT_CHECKLIST.md` and `Windows_Pilot_Log.csv`.
  2. `G11`: Live interactive Windows desktop visual/keyboard review at `1366×768` and `1920×1080`, `100%` / `125%`, dark & light themes.
  3. `G8`: Live Windows Service install, logout, and reboot test on an authorized test machine.
  4. Extended endurance: 1h / 8h / 24h steady-state idle CPU `<1%` soak.
  5. `G12`: Native Linux `pyudev` / `systemd` execution.
  6. Production signing/installers: Authenticode/GPG certificates (`development` Ed25519 manifests only right now), `ISCC.exe` / `makensis.exe` / `dpkg-deb`, Python `3.14.11` `SQLCipher`, elevated TPM 2.0 (`LEVEL_A`), and live vendor router drivers.

*Sprint stops at the pilot decision. No new feature sprint started.*
