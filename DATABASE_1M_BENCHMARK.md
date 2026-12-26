# One-Million-Event Database Benchmark — v1.4.0-SECURITY-RC2

Executed on `DESKTOP-ARR0LSB` (`LENOVO 20351`, Intel Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 `10.0.19044`, Python `3.14.11`) using the existing resumable benchmark (`scripts/resumable_benchmark.py`, isolated SQLite WAL database, zero competing disk I/O).

| Metric | 100,000 Events (Sprint 3 ref) | 250,000 Events (Sprint 10) | **1,000,000 Events (Sprint 10)** |
|---|---|---|---|
| Insert elapsed | `13.33 s` | `19.80 s` | **`114.59 s`** (`8,727` events/sec) |
| WAL checkpoint | `0.004 s` | `0.006 s` | **`0.006 s`** |
| Database size | `26.97 MB` | `68.20 MB` | **`272.64 MB`** |
| `page_100` latency (`p50` / `p95`) | `0.404 ms` / `1.969 ms` | `0.423 ms` / `1.222 ms` | **`0.336 ms` / `3.601 ms`** |
| `filtered_count` latency (`p50` / `p95`) | `2.911 ms` / `4.025 ms` | `6.472 ms` / `20.118 ms` | **`23.857 ms` / `71.995 ms`** |
| Backup duration | `1.86 s` | `1.96 s` | **`6.45 s`** |
| Restore + SHA-256 verify | `8.49 s` | `15.11 s` | **`73.81 s`** |
| Process RSS | — | `51.10 MB` | **`66.45 MB`** |

## Durability & Notes
- Full SQLite WAL mode (`PRAGMA foreign_keys = ON`, `PRAGMA synchronous = NORMAL`, `PRAGMA cache_size = -16000`) and SHA-256 backup verification remained enabled throughout.
- Indexed reverse-ID pagination stays sub-millisecond (`0.336 ms` `p50`) even at `1,000,000` events on a mechanical HDD.
