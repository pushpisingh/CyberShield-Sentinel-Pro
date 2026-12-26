# Security Performance Report — v1.4.0-SECURITY-RC2

Measured on `DESKTOP-ARR0LSB` (`LENOVO 20351`, Intel Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 `10.0.19044`, Python `3.14.11`).

## Compiled Executable Measurements (`1.4.0-SECURITY-RC2`)
| Metric | Measured Value | Target | Status |
|---|---|---|---|
| GUI cold startup to DB + keys ready (Unicode path) | **`3.73 s`** | `< 10 s` | `PASS` |
| GUI RSS (compiled native Windows, 52 tables, 12+4 tabs) | **`104.04 MB`** | `< 220 MB` | `PASS` |
| Agent RSS (compiled, 30.11 s run) | **`42.90 MB` avg / `43.29 MB` peak** | `< 80 MB` | `PASS` |
| Console RSS (compiled, mTLS listening) | **`46.24 MB`** | `< 80 MB` | `PASS` |
| Combined 3-process RSS | **`193.18 MB`** | — | Informational |
| Administrator login (`p50`, 5 samples, PBKDF2) | **`283.1 ms`** | `< 1000 ms` | `PASS` |
| Ed25519 evidence checkpoint (`p50`, 5 samples) | **`0.6 ms`** | `< 50 ms` | `PASS` |
| AES-256-GCM encrypted backup (`PBKDF2` 210k iters) | **`524.9 ms`** | `< 5 s` (small DB) | `PASS` |
| Historical full scan / incremental cached scan (unchanged collector) | `5.746 s` / `0.602 s` | `< 8 s` / `< 2 s` | `PASS` (ref) |

## GUI Memory Profile (`RC4 53.18 MB` vs `RC2 104.04 MB`)
Incremental offscreen RSS profiling explains the delta honestly:
- `python` start: `16.27 MB`
- `PySide6` + `QApplication`: `34.24 MB` (`+17.97 MB`)
- Imports (`cryptography`, `win32`, `reportlab`, etc.): `47.28 MB` (`+13.04 MB`)
- `Database` init: `48.68 MB` (`+1.40 MB`)
- `SecurityRuntime` init: **`50.04 MB` (`+1.36 MB`)**
- `MainWindow` eager 22-page + 16-tab Qt build: `82.41 MB` (`+32.37 MB`), plus native Windows theme/font cache on compiled launch (`104.04 MB`).
