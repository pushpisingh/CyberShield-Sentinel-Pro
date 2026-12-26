# Performance Profile (v1.2.0 / Sprint 3)

**Measured Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351` / IdeaPad G50-70 class, Windows 10 `10.0.19044`, Mechanical HDD, Python `3.14.11`)

## Per-Query In-Process COM WMI Breakdown (`scripts/profile_windows.py`)
| Step | Time (s) | Rows |
|---|---:|---:|
| `wmi_connect` | `0.126 s` | — |
| `Win32_ComputerSystem` | `0.212 s` | 1 |
| `Win32_BaseBoard` | `0.011 s` | 1 |
| `Win32_BIOS` | `0.007 s` | 1 |
| `Win32_Processor` | `0.011 s` | 1 |
| `Win32_PhysicalMemory` | `0.009 s` | 2 |
| `Win32_VideoController` | `0.073 s` | 2 |
| `Win32_DiskDrive` | `0.009 s` | 1 |
| `Win32_NetworkAdapter` | `0.082 s` | 2 |
| `Win32_SystemEnclosure` | `0.028 s` | 1 |
| `Win32_PnPEntity` | `0.965 s` | 89 |
| **Pure WMI query total** | **`1.533 s`** | — |

## Before vs After Optimization (End-to-End Collector)
| Metric | v1.1.0 (PowerShell CIM) | v1.2.0 (In-Process COM WMI + `arp -a`) | Target |
|---|---:|---:|---:|
| Full initial scan | `14.42 s` | **`6.236 s`** (**2.3× faster**) | `< 8.0 s` (**MET**) |
| Incremental scan (static cached) | `14.42 s` | **`6.479 s`** *(dominated by `Win32_PnPEntity` + failed TPM COM call + `gc.collect()`)* | `< 2.0 s` (further work) |
| Headless collector RSS | `23.2 MB` | **`33.19 MB` avg** (agent loop) | `< 80 MB` (**MET**) |
| Agent avg CPU (endurance) | — | **`0.29%`** (peak `0.8%`) | `< 1.0%` (**MET**) |
