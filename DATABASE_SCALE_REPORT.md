# Database Scale Report (v1.2.0 / Sprint 3)

**Runner:** [scripts/resumable_benchmark.py](scripts/resumable_benchmark.py) (isolated temp directory, production DB untouched).

## Measured 100,000-Event Resumable Benchmark
| Metric | Measured Value |
|---|---:|
| Target / inserted events | `100,000` |
| Insert elapsed time | `13.33 s` |
| WAL checkpoint (`TRUNCATE`) | `0.004 s` |
| Database size on disk | `26.97 MB` |
| 100-row pagination `p50` / `p95` | **`0.404 ms` / `1.969 ms`** |
| Filtered count `p50` / `p95` | **`2.911 ms` / `4.025 ms`** |
| Online backup | `1.86 s` |
| Checksum-verified restore | `8.49 s` |
| Process RSS | `42.18 MB` |

## Earlier 10,000-Event Measurement (`scripts/benchmark_db.py`)
- Insert: `0.31 s` | 100-row page: `0.45 ms` | Filtered count: `0.29 ms` | RSS: `34.22 MB`

## 250k / 500k / 1,000,000-Event Runs
Not completed inside interactive tool timeouts on this mechanical HDD. Execute offline anytime with resume support:
```powershell
python scripts/resumable_benchmark.py --out-dir bench_1m --events 1000000 --batch 25000
```
