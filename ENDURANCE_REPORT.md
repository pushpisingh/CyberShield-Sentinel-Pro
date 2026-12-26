# Production Agent Endurance Report — v1.4.0-SECURITY-RC2

Measured against the **actual compiled `CyberShield-Agent.exe`** (Windows x64, PyInstaller `6.22.3`, isolated Unicode data directory `build/RC2 Smoke/Äöü CyberShield/agent_data/`).

## Executed Short-Run Compiled Endurance & Restart Continuity
| Metric | Value |
|---|---|
| Actual elapsed duration | **`30.11 s`** (`6` samples at `5 s` intervals) |
| Average RSS | **`42.90 MB`** (target `< 80 MB`) |
| Peak RSS | **`43.29 MB`** |
| RSS growth | **`-0.47 MB`** (zero leak observed) |
| Average CPU | **`1.23%`** |
| Peak CPU | **`4.00%`** |
| Final thread count | `10` |
| Loopback IPC health pings | `6 / 6` OK (`all_pings_ok: true`) |
| Checkpoint sequence across controlled restart | **`[1, 2]`** (continuity verified!) |

## Extended Durations Not Yet Executed
| Target Duration | Status |
|---|---|
| 1 hour | `PLATFORM_VALIDATION_PENDING` (not executed in interactive session) |
| 8 hours | `PLATFORM_VALIDATION_PENDING` |
| 24 hours | `PLATFORM_VALIDATION_PENDING` |

*Extended 1h/8h/24h endurance durations have **not** been executed and are never claimed complete.*
