# Sprint 13 Correction Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC5

- **Transition:** `1.4.0-SECURITY-RC4` → **`1.4.0-SECURITY-RC5`**
- **Checkpoint:** `.checkpoints/v1.4.0_SECURITY_RC4_before_sprint13.zip` (`267` files, `429,405` bytes)
- **Single-Pass Final Regression:** **`138 passed in 177.83s`**, `0` failed, `0` skipped, **`0` warnings** (`-W error::ResourceWarning`), **`84.94%` overall coverage** (`8,600` statements; `build/sprint13/final_junit.xml`, `final_cov.json`)
- **Critical Module Coverage:** `identity.py` `95.8%`, `session_manager.py` `93.2%`, `inventory.py` `91.9%`, `acceptance_wizard.py` `91.8%`, `event_origin.py` `90.0%`, `agent.py` `89.8%`
- **Note on `test_rc4_monitoring.py`:** The original external file was not present in the workspace; `tests/test_rc4_monitoring.py` faithfully reconstructs the 9 checks (2 passing + `F1`–`F7`) and passes **`9 / 9`**.
- **Release Output:** `release/1.4.0-SECURITY-RC5/` (all prior releases untouched)

## Before vs After — All 7 Independent Findings (`F1`–`F7`)

| Finding | Affected Module(s) | RC4 Reproduced Before | RC5 Correction & Measured After | Regression Test |
|---|---|---|---|---|
| **F1** Windows event origin | `windows/device_listener.py`, `event_origin.py`, `agent.py` | `windows_wm_devicechange` not in allowlist (**`False`**) | Shared `EventOrigin.WINDOWS_NATIVE` classifies `windows_wm_devicechange` as physical native (**`True`**) | `test_indep_f1_windows_wm_devicechange_is_native_physical` |
| **F2** Linux event origin | `linux/device_listener.py`, `event_origin.py`, `agent.py` | `linux_pyudev` not in allowlist (**`False`**) | Shared `EventOrigin.LINUX_NATIVE` classifies `linux_pyudev` as physical native (**`True`**) | `test_indep_f2_linux_pyudev_is_native_physical` |
| **F3** Synthetic/default notification | `event_dispatcher.py`, `event_origin.py`, `acceptance_wizard.py` | Default `source="native_listener"` qualified as physical (**`True`**) | Default changed to `source="unknown"`; `UNKNOWN` yields **`UNVERIFIED_ORIGIN`**, `SYNTHETIC` yields **`SYNTHETIC_PASS`** — never `PHYSICAL_PASS` | `test_indep_f3_default_notification_not_physical`, `test_agent_integration_default_synthetic_notification_cannot_yield_physical_pass` |
| **F4** Stale positive inventory | `hardware/inventory.py`, `event_origin.py` | `T12` scan after `T15` removal set **`connected=1, sessions=2`** | Bidirectional UTC-epoch comparison (`parse_utc_epoch`) skips state change & session reopen while preserving historical observation (`connected=0, sessions=1, obs=1`) | `test_indep_f4_stale_positive_inventory_does_not_reopen_session` |
| **F5** Session UUID mismatch | `hardware/acceptance_wizard.py` | Arrival `S1` + removal `S2` returned **`PHYSICAL_PASS`** | Rejected with **`SESSION_MISMATCH`** (`cycles_completed=0`, status **`INCOMPLETE`**); missing removal session returns `EVIDENCE_INCOMPLETE`; reused session returns `duplicate_session_uuid` | `test_indep_f5_session_uuid_mismatch_rejected` |
| **F6** Unpersisted removal | `hardware/acceptance_wizard.py` | `persisted=False` removal returned **`PHYSICAL_PASS`** | Rejected with **`REMOVAL_NOT_PERSISTED`** (`cycles_completed=0`, status **`INCOMPLETE`**); arrival failure returns **`ARRIVAL_NOT_PERSISTED`** | `test_indep_f6_unpersisted_removal_rejected` |
| **F7** Run counter leakage | `hardware/acceptance_wizard.py` | New physical run kept **`cycles_completed=1`** from prior synthetic run | Every `start_session()` generates a fresh `test_run_uuid`, zeroes all counters, clears pending/seen sets, and archives previous runs in `run_history` (explicit `resume_unfinished_session()` retains progress) | `test_indep_f7_new_test_run_isolated_from_previous_synthetic_run` |

## Production Benchmark & Compiled `1.4.0-SECURITY-RC5` Validation
- **`PRODUCTION_EVENT_PROCESSING_BENCHMARK` (`1,000` observations):** `1,000` accepted, `1,000` persisted events, `500` enrichments, `500 / 500` closed sessions, `64` alerts, `0` dropped, both HMAC chains OK, **`51.7` obs/sec (`19.33 s`)**, `32.68 MB` RSS.
- **`CyberShield-Sentinel-Pro.exe` (Unicode path):** `alive: true`, **`startup_s: 3.2 s`**, `rss_mb: 110.01 MB`, **`user_tables: 53`**.
- **`CyberShield-Agent.exe` (`30.18 s` endurance):** `avg_rss_mb: 45.31 MB`, `peak_rss_mb: 45.49 MB`, `rss_growth_mb: 0.29 MB`, `avg_cpu_pct: 1.82%`, `final_threads: 12`, `final_handles: 240`, `unexpected_exits: 0`, `ipc_ok_count: 6`, **`last_monitoring_state: native_monitoring_active`**, `evidence_checkpoints: 1`, `security_events: 60`.
  *(Note: the agent received a live Windows OS notification during the run; this does **not** substitute for formal 20-cycle human physical USB insertion/removal acceptance.)*
- **`CyberShield-Console.exe`:** `alive: true`, `rss_mb: 46.15 MB`, `tls_port_open: true`.

## Remaining Honest Limitations
- Formal 20-cycle physical USB acceptance (`G2`), live vendor router drivers (`snmpv3`/`netconf`/`restconf`/`vendor_api`), extended 1h/8h/24h endurance runs, Windows Service install/reboot (`G8`), native Linux (`G12`), installer compilers (`ISCC.exe`/`makensis.exe`/`dpkg-deb`), Authenticode/GPG code signing, `LEVEL_A` TPM, and live `SQLCipher` remain pending environment/hardware/credentials.
