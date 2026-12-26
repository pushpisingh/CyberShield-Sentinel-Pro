# Security Performance Comparison — v1.3.0-RC4 vs v1.4.0-SECURITY-RC1

Measured on `DESKTOP-ARR0LSB` (`LENOVO 20351`, Intel Core i3-4030U, 16 GB RAM, mechanical HDD, Windows 10 `10.0.19044`, Python `3.14.11`).

| Metric | v1.3.0-RC4 Reference | v1.4.0-SECURITY-RC1 Measured | Target | Status |
|---|---|---|---|---|
| Full hardware scan (collector unchanged) | `5.746 s` | `5.746 s` (reference; unchanged path) | `< 8 s` | `PASS` |
| Incremental cached scan (collector unchanged) | `0.602 s` | `0.602 s` (reference; unchanged path) | `< 2 s` | `PASS` |
| Compiled GUI executable RSS (cold launch) | `53.18 MB` (minimal smoke) | `107.77 MB` (full Security Center + 53 tables + manifest) | `< 220 MB` | `PASS` |
| Compiled Agent executable RSS | Not separately measured in RC4 smoke | `42.52 MB` | `< 80 MB` | `PASS` |
| Compiled Console executable RSS | Not separately measured in RC4 smoke | `46.48 MB` | `< 80 MB` | `PASS` |
| GUI manifest verify (`203` files, SHA-256 + Ed25519) | `N/A` | `1072.5 ms` (startup only, off hot path) | Startup only | `PASS` |
| Agent manifest verify (`51` files) | `N/A` | `282.8 ms` (startup only) | Startup only | `PASS` |
| Console manifest verify (`55` files) | `N/A` | `290.3 ms` (startup only) | Startup only | `PASS` |
| Admin login (PBKDF2 password verify) | `N/A` | `279.7 ms` | `< 1000 ms` | `PASS` |
| Evidence checkpoint signing + DB insert | `N/A` | `1.1 ms` | `< 50 ms` | `PASS` |
| AES-256-GCM encrypted backup (`PBKDF2` 210k iters) | `N/A` | `425.0 ms` | `< 5 s` (small DB) | `PASS` |

## Hot-Path Isolation
Manifest verification, policy signature verification, PBKDF2 login, and AES-256-GCM backup encryption **never** execute inside native hardware arrival/removal callbacks.
