# Two-Stage Hardware Event Pipeline Report (v1.3.0)

## Architecture (`cybershield/hardware/two_stage_pipeline.py`)
- **Stage A — Immediate Event Registration:** Extracts VID/PID/serial hint/interface GUID directly from OS device path (`0 ms`, zero WMI), persists preliminary event row in SQLite, evaluates immediately applicable rules, triggers preliminary notification, and enqueues `event_uuid` onto a bounded background queue.
- **Stage B — Asynchronous Background Enrichment:** Enriches the **exact same `event_uuid`** row with manufacturer, model, serial, hardware class, parent device, and approval context. Never emits a second physical connection event. Handles devices removed before enrichment completes (`enrichment_status='partial_removed'`).

## Measured Windows Collector Latency (`LENOVO 20351`, Windows 10)
| Metric | v1.1.0 | v1.2.0 | v1.3.0 | Target |
|---|---:|---:|---:|---:|
| Full initial scan | `14.42 s` | `6.236 s` | **`5.746 s`** | `< 8.0 s` (**MET**) |
| Incremental cached scan | `14.42 s` | `6.479 s` | **`0.602 s`** | `< 2.0 s` (**MET — 10.8× faster**) |
| Permission cache (`tpm`) | None | None | **Active (`tpm_cached: true`)** | Skip repeated denied calls |
