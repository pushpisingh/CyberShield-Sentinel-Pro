# Database Regression & 1M-Event Benchmark Status (v1.3.0)

## Investigating Sprint 2 (`7.92 s`) vs Sprint 3 (`13.33 s`) at 100k Events
- Sprint 2 used `benchmark_db.py` (plain sequential inserts with zero `OR IGNORE` conflict lookups, no WAL checkpoint timing).
- Sprint 3 used `resumable_benchmark.py` (`INSERT OR IGNORE`, checkpoint JSON disk writes between batches, explicit `PRAGMA wal_checkpoint(TRUNCATE)` + 10× repeated `p50`/`p95` queries).
- Measured query latency remained sub-millisecond for pagination (`p50=0.404 ms`, `p95=1.969 ms`) and single-digit milliseconds for filtered counts (`p50=2.911 ms`, `p95=4.025 ms`).

## 250k / 500k / 1,000,000 Events
Status: `VALIDATION_PENDING` offline run via:
```powershell
python scripts/resumable_benchmark.py --out-dir bench_1m --events 1000000 --batch 25000
```
