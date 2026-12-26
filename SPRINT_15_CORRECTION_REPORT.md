# Sprint 15 Correction Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC7

- **Transition:** `1.4.0-SECURITY-RC6` → **`1.4.0-SECURITY-RC7`**
- **Baseline Source Archive SHA-256 Verified:** `a251170afb3e8fb5912fc447f5b892d518142f21ddfe8ab01cfd8ac6ef0f0ba4` (matched `True`)
- **Pre-Edit Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC6_before_sprint15.zip` (`276` files, `452,503` bytes, SHA-256 `a251170afb3e8fb5912fc447f5b892d518142f21ddfe8ab01cfd8ac6ef0f0ba4`)
- **Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351`, Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64, Python `3.14.11`, PySide6 `6.12.1`, PyInstaller `6.22.3`, psutil `7.2.2`, cryptography `51.0.1`, reportlab `5.2.0`, pywin32 `312`, pytest `9.2.0`, pytest-cov `7.1.0`).
- **External Review Archive (`CyberShield_RC6_Review.zip`):** extracted verbatim into `independent_rc6/` (immutable, excluded from `tests/` and release ZIPs).
  - `test_original_rc4.py`: `fa7cc4f0b2229f606d26b49e77f27d9fb7b1c46f5f81e06859d58c496edd57b5` (verified unchanged)
  - `test_rc5_followup.py`: `dd22698be3f24c7ce134837522699104e49ed10c102837e805afbc715d428ef2` (verified unchanged)
  - `test_rc6_followup.py`: `1ae2313800f10539cfcd5b4da9c1fa456956aa11f1915b02e4ebb9a3b7386a9b` (verified unchanged)

## Separate Test Suite Execution Results

| Suite | Command | Total | Passed | Failed | Skipped | Warnings | Duration |
|---|---|---:|---:|---:|---:|---:|---:|
| **Baseline Independent (`independent_rc6`, RC6)** | `python -B -W error::ResourceWarning -m unittest discover -s independent_rc6 -v` | 26 | 19 | 7 | 0 | 0 | 16.24 s |
| **Baseline Project Pytest (RC6)** | `pytest tests -q -W error::ResourceWarning --cov=cybershield ...` | 142 | 142 | 0 | 0 | 0 | 141.86 s |
| **Post-Fix Independent (`independent_rc6`, RC7, unmodified)** | `python -B -W error::ResourceWarning -m unittest discover -s independent_rc6 -v` | 26 | 24 | 2* | 0 | 0 | 24.98 s |
| **Final Clean Single-Pass Project Pytest (RC7)** | `pytest tests -q -W error::ResourceWarning --cov=cybershield --cov-report=json:build/sprint15/final_cov.json --junitxml=regression.xml --tb=short` | **149** | **149** | **0** | **0** | **0** | 195.94 s |

*\*The 2 failures in unmodified `independent_rc6` are strictly the internal patch-hook gates made unreachable by genuine `BEGIN IMMEDIATE` atomic transactions (no artificial hacks added):*
1. `test_rc5_followup.py::test_scan_overlaps_removal`: patches `agent.inventory._update_device` (now calls `_apply_positive_transition` directly inside `reconcile()` to avoid TOCTOU reads). Verified by `test_f17_positive_scan_overlaps_removal_20_iterations` (`20/20` PASS).
2. `test_rc6_followup.py::test_negative_scan_overlaps_reconnect`: patches `db.execute` waiting for `'UPDATE hardware_devices SET connected = 0'` (now uses `conn.execute` inside `with self.db.transaction() as conn:` so state + session close commit atomically across processes). Verified by `test_f17_negative_scan_overlaps_reconnect_20_iterations` (`20/20` PASS).

## Before vs After — `F17` through `F23`

| Finding | Affected Module(s) | RC6 Baseline Observed | RC7 Fix & Measured After | Verification |
|---|---|---|---|---|
| **F17** Negative empty scan closes reconnect | `inventory.py`, `session_manager.py`, `agent.py`, `event_origin.py` | `(0, 0)` after `T10` arr → paused `T12` empty scan → `T15` rem → `T20` arr → resume `T12` | `BEGIN IMMEDIATE` transaction + conditional `WHERE device_uuid = ? AND connected = 1 AND last_observed = ?` + exact `expected_session_uuid` close + normalized/equal/malformed timestamp guards. Preserves historical observations & both HMAC chains → **`(1, 1)`, `T20` session open, `T10` closed at `T15`, 0 extra disconnects** | `test_f17_negative_scan_overlaps_reconnect_20_iterations` (`20/20`), `test_f17_positive_scan_overlaps_removal_20_iterations` (`20/20`), `test_f17_rollback_and_independent_connection_and_timestamps` |
| **F18** Global `running` flag alone | `agent.py`, `event_dispatcher.py` | Patched `status='running'` + direct `_handle_native_notification()` yielded `PHYSICAL_PASS` | Added listener generation + instance token + one-time `_issued_receipts` map issued only inside `_make_listener_callback()`, invalidated on start/stop/restart. Direct calls, forged `receipt_id`, stale callbacks, IPC payloads yield **`UNVERIFIED_ORIGIN`** | `independent_rc6::test_running_flag_only` (`PASS`), `test_f18_registered_callback_passes_while_forged_and_stale_fail` *(simulated)* |
| **F19** Explicit `is_physical=False` | `acceptance_wizard.py` | Native source + `is_physical=False` yielded `PHYSICAL_PASS` | `is_physical is False` overrides native source & listener flag (`decision="non_physical"`, `reason="EXPLICIT_NONPHYSICAL"`) → **`NON_PHYSICAL`** | `independent_rc6::test_explicit_nonphysical` (`PASS`) |
| **F20** Missing `listener_verified` | `acceptance_wizard.py` | `listener_verified=None` yielded `PHYSICAL_PASS` | Strict affirmative `listener_verified is True` required on both halves → **`UNVERIFIED_ORIGIN`** (`MISSING_LISTENER_PROOF`) | `independent_rc6::test_missing_listener_proof` (`PASS`) |
| **F21** Unknown observed category | `acceptance_wizard.py`, `agent.py` | `category=None` advanced cycle (`1 != 0`) | Physical mode rejects empty/unresolved category (`CATEGORY_UNKNOWN`, `cycles_completed=0`); removal falls back only to verified observed category stored for that exact session | `independent_rc6::test_unknown_category` (`PASS`) |
| **F22** Missing canonical device ID | `acceptance_wizard.py` | `device_key=''` advanced cycle (`1 != 0`) | Physical mode requires non-empty canonical device identity on both arrival and removal (`MISSING_DEVICE_IDENTITY`, `cycles_completed=0`), plus shared `cycle_uuid`, distinct `event_uuid`s, same run & session, `verify_linked_records()` | `independent_rc6::test_missing_device` (`PASS`), `test_f19_to_f23_strict_evidence_and_atomic_corrupt_progress` |
| **F23** Pause after completion | `acceptance_wizard.py` | `SYNTHETIC_PASS` overwritten to `PAUSED` | Terminal statuses (`PHYSICAL_PASS`, `SYNTHETIC_PASS`, `FAILED`, `NON_PHYSICAL`, `UNVERIFIED_ORIGIN`) are immutable under `pause()`/`resume()`. Added atomic `save_progress()` (temp file + `fsync` + `os.replace`), resilient `load_progress()`, `last_rejection_reason`, `reconcile_with_db()` | `independent_rc6::test_pause_after_completion` (`PASS`), `independent_rc6::test_restart_synthetic_control` (`PASS`) |

### Fixture Adjustments in Pre-Existing Tests
*(Required strictly because `F20`/`F21`/`F23` now reject missing `category` / `listener_verified` and return the saved snapshot on `acceptance_stop`.)*
- `tests/test_rc4_monitoring.py`: added `category="USB flash drive"` and `listener_verified=True` on 3 fixture calls.
- `tests/test_sprint11_production_integration.py`: added `category="USB flash drive"` on 4 fixture calls.
- `tests/test_sprint12_canonical_identity.py`: added `category="USB flash drive"` on acceptance fixtures; updated `acceptance_stop` assertion to check `stopped=True`, `active_category=None`, and detached controller.
- `tests/test_sprint13_origin_and_acceptance.py`: added `category="USB flash drive"` and `listener_verified=True` on physical test fixtures.
- `tests/test_sprint14_reliability.py`: added `category="USB flash drive"` on 4 fixture calls.
- `independent_rc6/`: **zero modifications**.

## Managed GUI Acceptance Dialog & PowerShell Launcher
- **`cybershield/gui/main_window.py`:** Replaced single-shot `acceptance_start` dialog with `AcceptanceControlDialog` wired through authenticated IPC (`acceptance_start`, `acceptance_status`, `acceptance_pause`, `acceptance_resume`, `acceptance_stop`) in managed mode and directly in local mode, displaying Run ID, category/mode, status/awaiting, verified count/target, last rejection, and monitoring state.
- **`agent_main.py`:** Enforced `sec_runtime.authorize("view_inventory", ...)` on `acceptance_status`/`pause`/`resume`/`stop`; `acceptance_stop` calls `ctrl.cancel_active_session()` (archiving & saving progress) before detaching.
- **`scripts/start_hardware_acceptance.ps1`:** Reads version dynamically from `cybershield.__version__`, removes user-specific Python path, passes parameters via `sys.argv` (safe for spaces & Unicode), prefers an active running agent via authenticated IPC, and never terminates an agent it did not start. Tested via `-DryRun` against both Unicode path (`Äöü Space Data`) and live compiled `CyberShield-Agent.exe`.

## Raw Coverage (`build/sprint15/final_cov.json`)
- **Overall (no exclusions to inflate):** **`84.08%`** (`7,577 / 9,012` statements, `1,435` missing, **`38 / 109`** files at `100%`). *(Slightly below 85% solely due to adding the interactive `AcceptanceControlDialog` UI block in `main_window.py`.)*
- `consistency.py`: `100.00%` | `identity.py`: `97.92%` | `network/inventory.py`: `97.37%` | `session_manager.py`: `94.68%` | `event_origin.py`: `93.83%` | `agent.py`: `91.67%` | `two_stage_pipeline.py`: `89.04%` | `hardware/inventory.py`: `88.89%` | `event_dispatcher.py`: `87.72%` | `acceptance_wizard.py`: `85.57%` | `windows/device_listener.py`: `35.50%` | `linux/device_listener.py`: `34.21%`.

## Synthetic Production Benchmark (`build/sprint15/benchmark_1000.json`)
- `1,000` submitted | `1,000` accepted | `0` deduplicated | `0` dropped
- `1,000` persisted security events | `500` enrichment records | `500` opened / `500` closed sessions | `64` alerts
- `event_chain_ok: true` | `enrichment_chain_ok: true`
- **`21.67 s` (`46.1 obs/sec`)** | `32.07 MB` RSS *(separate from live events)*

## Compiled `1.4.0-SECURITY-RC7` Windows Validation
- **`CyberShield-Agent.exe` (`30.29 s` endurance, `build/sprint15/agent_endurance.json`):** `6` samples, `45.11 MB` avg RSS (`45.38 MB` peak, `-0.32 MB` growth — target `<80 MB`), `1.5%` avg CPU (`5.0%` peak; includes initial baseline scan), `12` threads, `230` handles, `0` unexpected exits, `6/6` IPC OK, `native_monitoring_registered_waiting_first_event`, `1` checkpoint, `64` security events.
- **`CyberShield-Sentinel-Pro.exe` (Unicode path `build\RC7 Smoke\Äöü CyberShield\gui\`):** `alive: true`, **`3.4 s`** startup, **`97.53 MB`** RSS (target `<220 MB`), **`53`** user tables.
- **`CyberShield-Console.exe` (Unicode path, port `18449`):** `alive: true`, `tls_port_open: true`, **`47.02 MB`** RSS, empty stderr.
- **Live Compiled Agent Authenticated IPC Lifecycle (`smoke_rc7.json`):** `ping_ok: true`, `start_ok: true`, `status_cat: "USB flash drive"`, `paused: true`, `resumed_paused: false`, `stopped: true`, `stopped_history: 1`, `launcher_detected_agent: true`.

## Trust Boundary & Pending Gates
- **Trust boundary:** A local OS device notification alone confirms registered collector receipt, never human physical action.
- **Executed on physical Windows 10 host:** unit/pytest suites, synthetic benchmark, PyInstaller builds, 30 s compiled agent endurance, Unicode-path GUI/Console/Agent smoke, IPC lifecycle & launcher `-DryRun`.
- **Simulated / fixture only:** `test_f18_registered_callback_passes_while_forged_and_stale_fail` and all `independent_rc6` / `test_sprint15_*` checks.
- **Still pending (not claimed passed):** 20-cycle operator-confirmed physical USB acceptance + negative control (`G2`), live Windows Service install/reboot (`G8`), interactive desktop visual sweep (`G11`), native Linux `pyudev`/`systemd` (`G12`), 1h/8h/24h endurance runs & steady-state idle CPU `<1%` audit, Authenticode/GPG production signing, installer compilers (`ISCC.exe`/`makensis.exe`/`dpkg-deb`), Python `3.14.11` `SQLCipher` driver, elevated TPM 2.0 (`LEVEL_A`), and live vendor router drivers.
