"""DATABASE_STORAGE_BENCHMARK — Resumable isolated SQLite storage benchmark (direct SQLite inserts, not full event pipeline)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import time
from pathlib import Path

import psutil

from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return round(ordered[idx], 3)


def run_resumable(out_dir: Path, target_events: int = 100_000, batch_size: int = 25_000, cleanup: bool = False) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    free_mb = shutil.disk_usage(out_dir).free / (1024 * 1024)
    if free_mb < 256:
        raise RuntimeError(f"Insufficient disk space ({free_mb:.0f} MB free; need >= 256 MB).")

    ckpt_path = out_dir / "checkpoint.json"
    db_path = out_dir / "scale_bench.db"
    state = json.loads(ckpt_path.read_text(encoding="utf-8")) if ckpt_path.exists() else {"inserted": 0, "elapsed_sec": 0.0}

    db = Database(db_path)
    db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('BENCH', 'BENCH', '2026-01-01T00:00:00Z')")
    proc = psutil.Process(os.getpid())

    inserted = int(state["inserted"])
    total_elapsed = float(state["elapsed_sec"])
    while inserted < target_events:
        n = min(batch_size, target_events - inserted)
        t0 = time.perf_counter()
        rows = [
            (
                f"r-{inserted + i}",
                "DEVICE_OBSERVED" if i % 5 else "DEVICE_CONNECTED",
                "BENCH",
                f"Dev-{i % 128}",
                f"2026-12-{(i % 28) + 1:02d}T{(i % 24):02d}:{(i % 60):02d}:00Z",
                "verified_fact", "bench", "Informational" if i % 10 else "Medium",
                f"Resumable bench row {inserted + i}",
            )
            for i in range(n)
        ]
        db.executemany(
            "INSERT OR IGNORE INTO security_events (event_uuid, event_type, endpoint_id, asset_name, timestamp, certainty, source, severity, summary) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        dt = time.perf_counter() - t0
        inserted += n
        total_elapsed += dt
        rate = inserted / max(0.001, total_elapsed)
        eta = (target_events - inserted) / max(0.001, rate)
        ckpt_path.write_text(json.dumps({"inserted": inserted, "elapsed_sec": round(total_elapsed, 2), "eta_sec": round(eta, 2)}), encoding="utf-8")

    # Repeated query latency percentiles
    page_ms: list[float] = []
    filt_ms: list[float] = []
    for _ in range(10):
        t = time.perf_counter()
        db.fetch_all("SELECT id, timestamp, event_type, severity, summary FROM security_events ORDER BY id DESC LIMIT 100")
        page_ms.append((time.perf_counter() - t) * 1000.0)
        t = time.perf_counter()
        db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type = 'DEVICE_CONNECTED'")
        filt_ms.append((time.perf_counter() - t) * 1000.0)

    t_cp = time.perf_counter()
    db.get_connection().execute("PRAGMA wal_checkpoint(TRUNCATE);")
    cp_sec = round(time.perf_counter() - t_cp, 3)

    db_mb = round(db_path.stat().st_size / (1024 * 1024), 2)
    t_b = time.perf_counter()
    bak_path, _digest = backup_database(db_path, out_dir / "backups")
    bak_sec = round(time.perf_counter() - t_b, 2)
    db.close()

    t_r = time.perf_counter()
    restore_database(bak_path, out_dir / "restored.db", verify_checksum=True)
    res_sec = round(time.perf_counter() - t_r, 2)

    report = {
        "target_events": target_events,
        "inserted_events": inserted,
        "insert_elapsed_sec": round(total_elapsed, 2),
        "wal_checkpoint_sec": cp_sec,
        "db_size_mb": db_mb,
        "page_100_p50_ms": _pct(page_ms, 0.5),
        "page_100_p95_ms": _pct(page_ms, 0.95),
        "filtered_count_p50_ms": _pct(filt_ms, 0.5),
        "filtered_count_p95_ms": _pct(filt_ms, 0.95),
        "backup_sec": bak_sec,
        "restore_sec": res_sec,
        "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
    }
    if cleanup:
        shutil.rmtree(out_dir, ignore_errors=True)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", default="bench_out")
    p.add_argument("--events", type=int, default=100_000)
    p.add_argument("--batch", type=int, default=25_000)
    p.add_argument("--cleanup", action="store_true")
    args = p.parse_args()
    print(json.dumps(run_resumable(Path(args.out_dir), args.events, args.batch, args.cleanup), indent=2))
