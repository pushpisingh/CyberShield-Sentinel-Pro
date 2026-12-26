# CyberShield Sentinel Pro — Performance & Benchmark Report (v1.1.0)

**Date:** 2026-12-23  
**Measured Hardware:** `DESKTOP-ARR0LSB` — `LENOVO 20351` (IdeaPad G50-70 class), Windows 10 `10.0.19044`, Mechanical HDD, Python `3.14.11`  
**Method:** Isolated temporary SQLite WAL database via [scripts/benchmark_db.py](scripts/benchmark_db.py) (production database untouched).

## 1. Host Collector Measurements
| Metric | Measured Value | Target | Notes |
|---|---|---|---|
| Full initial Windows scan (`windows_cim` + `psutil` + `Get-NetNeighbor`) | `14.42 s` | `< 8 s` (stretch) | Includes `3.17 s` PowerShell process startup overhead |
| Headless collector RSS memory | `23.2 MB` | `< 80 MB` | Met (3.4× under target) |
| Discovered hardware devices | `43` across `21` categories | — | Live host scan |
| Discovered LAN neighbors | `2` | — | Live host neighbor table |
| Win32 `WM_DEVICECHANGE` listener start/stop | `< 1 s`, clean | `< 2 s` event latency | Verified live headlessly |

## 2. Isolated SQLite WAL Scale Benchmark (Measured)
| Events | DB Size (MB) | Insert Stage (s) | 100-Row Page (ms) | Filtered Count (ms) | Peak Process RSS (MB) |
|---:|---:|---:|---:|---:|---:|
| **10,000** | `0.00`* | `0.31 s` | `0.45 ms` | `0.29 ms` | `34.22 MB` |
| **100,000** | `28.08 MB` | `7.92 s` | `0.78 ms` | `8.52 ms` | `54.82 MB` |
| **500,000 / 1,000,000** | *Not completed* | *Exceeded 240 s interactive timeout* | — | — | — |

*\*At 10,000 rows the main `.db` file had not yet checkpointed from the `-wal` sidecar file.*

- **100,000-event online backup:** **`1.16 s`**
- **100,000-event checksum-verified restore:** **`5.92 s`**

## 3. Optimization Opportunities Identified
1. Replace the `3.17 s` PowerShell spawn overhead with in-process `win32com.client` WMI queries or cached static hardware fields (`motherboard`, `cpu`, `ram`, `bios`) to pull initial scans under `8 s`.
2. Add explicit `PRAGMA wal_checkpoint(TRUNCATE)` before reporting database size and after bulk maintenance.
3. For 500k–1M event tests on mechanical HDDs, execute `python -m scripts.benchmark_db` offline without an interactive timeout.
