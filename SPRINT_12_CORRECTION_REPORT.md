# Sprint 12 Correction Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC4

- **Transition:** `1.4.0-SECURITY-RC3` → **`1.4.0-SECURITY-RC4`**
- **Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC3_before_identity_fixes.zip` (`264` files, `418,340` bytes)
- **Single-Pass Final Regression:** **`124 passed in 133.88s`**, `0` failed, `0` skipped, **`0` warnings** (`-W error::ResourceWarning`), **`84.71%` overall coverage** (`8,477` statements; `build/sprint12/final_junit.xml`, `final_cov.json`)
- **Critical Module Coverage:** `identity.py` `95.8%`, `session_manager.py` `93.2%`, `two_stage_pipeline.py` `92.5%`, `inventory.py` `91.4%`, `agent.py` `88.5%`, `acceptance_wizard.py` `87.9%`, `event_dispatcher.py` `87.2%`
- **Release Output:** `release/1.4.0-SECURITY-RC4/` (all prior releases untouched)

## Before vs After — All 5 Verified Cases

| Case | Scenario | RC3 Observed | RC4 Measured | Evidence |
|---|---|---|---|---|
| **CASE 1** | Native arrival → matching inventory → native removal → empty inventory | **`2`** hardware records, **`2`** sessions, `DEVICE_CONNECTED=1` (+ inventory event), **`3`** `DEVICE_DISCONNECTED` | **`1`** physical device, **`1`** session (closed), **`1`** connect event, **`1`** disconnect event, HMAC chain valid | `test_case1_canonical_identity_single_device_single_session` |
| **CASE 2** | Explicitly synthetic acceptance observations (`is_physical=False`) | Incorrectly returned **`PASSED`** | Returns **`SYNTHETIC_PASS`** — never `PHYSICAL_PASS` | `test_acceptance_rejects_synthetic_as_physical_unmatched_and_unclosed` |
| **CASE 3** | Unmatched arrival (`DEV-A`) and removal (`DEV-B`) | Incorrectly returned **`PASSED`** | Rejected (`device_identity_mismatch`), **`0` cycles**, status **`INCOMPLETE`** | `test_acceptance_rejects_synthetic_as_physical_unmatched_and_unclosed` |
| **CASE 4** | Removal without confirmed `session_closed=True` | Incorrectly returned **`PASSED`** | Rejected (`session_not_closed`), **`0` cycles**, status **`INCOMPLETE`** | `test_acceptance_rejects_synthetic_as_physical_unmatched_and_unclosed` |
| **CASE 5** | Managed GUI with active external monitoring agent | Attached to inactive local agent object | Delegates via authenticated loopback IPC (`acceptance_start` / `status` / `pause` / `resume` / `stop`) to the active external agent | `test_managed_agent_ipc_acceptance_lifecycle` + `MainWindow._open_acceptance_wizard` |

## Additional Verified Reconciliation Safety Fixes
- **Partial inventory safety:** Absent devices are **never** falsely disconnected when `collection.unavailable_sources` is non-empty.
- **Timestamp safety:** Stale inventory scans (`collected_at < last_observed`) never overwrite or disconnect newer native observations.
- **Serial-less & composite devices:** Distinct `instance_id`s with matching `VID:PID` never merge; approved device status survives subsequent metadata enrichment.
- **Restart recovery:** Open session state persists across `MonitoringAgent` restarts and closes cleanly on subsequent removal.
- **Production event benchmark (`1,000` observations):** `1,000` accepted, `1,000` persisted events, `500` enrichments, `500 / 500` sessions closed, `64` alerts, `0` dropped, both HMAC chains intact, **`48.0` obs/sec (`20.81 s`)**, `32.31 MB` RSS.

## Compiled `1.4.0-SECURITY-RC4` Validation (Unicode Path)
- `CyberShield-Sentinel-Pro.exe`: `alive: true`, **`startup_s: 3.2 s`**, `rss_mb: 110.74 MB`, **`user_tables: 53`**
- `CyberShield-Agent.exe`: `30.28 s` endurance, `44.73 MB` avg RSS (`-0.46 MB` growth), `1.3%` avg CPU, `12` threads, `230` handles, `0` unexpected exits, `6/6` IPC OK, **`native_monitoring_registered_waiting_first_event`**, `46` live collected events, `1` checkpoint
- `CyberShield-Console.exe`: `alive: true`, `rss_mb: 46.25 MB`, `tls_port_open: true`

## Remaining Honest Limitations
- Physical 20-cycle USB acceptance (`G2`), live vendor router drivers (`snmpv3`/`netconf`/`restconf`/`vendor_api`), extended 1h/8h/24h endurance runs, Windows Service install/reboot (`G8`), native Linux (`G12`), installer compilers (`ISCC.exe`/`makensis.exe`/`dpkg-deb`), Authenticode/GPG code signing, `LEVEL_A` TPM, and live `SQLCipher` remain pending environment/hardware/credentials.
