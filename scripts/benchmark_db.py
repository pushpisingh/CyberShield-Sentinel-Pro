"""Isolated SQLite scale benchmark (10k / 100k / 500k / 1M events) — never touches production DB."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

import psutil

from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database


def run_benchmark(levels: tuple[int, ...] = (10_000, 100_000, 500_000, 1_000_000)) -> dict:
    proc = psutil.Process(os.getpid())
    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="cybershield_bench_") as tmpdir:
        tmp = Path(tmpdir)
        db_path = tmp / "bench.db"
        db = Database(db_path)
        db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('BENCH-EP', 'BENCH-EP', '2026-01-01T00:00:00Z')")

        inserted = 0
        chunk = 25_000
        for target in levels:
            t_ins = time.perf_counter()
            while inserted < target:
                n = min(chunk, target - inserted)
                rows = [
                    (
                        f"ev-{inserted + i}",
                        "DEVICE_OBSERVED" if (i % 5) else "DEVICE_CONNECTED",
                        "BENCH-EP",
                        f"Device-{i % 128}",
                        f"2026-12-{(i % 28) + 1:02d}T{(i % 24):02d}:{(i % 60):02d}:00Z",
                        "verified_fact",
                        "bench",
                        "Informational" if (i % 10) else "Medium",
                        f"Benchmark observation #{inserted + i}",
                    )
                    for i in range(n)
                ]
                db.executemany(
                    "INSERT INTO security_events (event_uuid, event_type, endpoint_id, asset_name, timestamp, certainty, source, severity, summary) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
                inserted += n
            ins_sec = time.perf_counter() - t_ins

            t_q = time.perf_counter()
            page = db.fetch_all("SELECT id, timestamp, event_type, severity, summary FROM security_events ORDER BY id DESC LIMIT 100")
            page_ms = (time.perf_counter() - t_q) * 1000.0

            t_f = time.perf_counter()
            cnt_med = db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type = 'DEVICE_CONNECTED'")
            filt_ms = (time.perf_counter() - t_f) * 1000.0

            db_mb = round(db_path.stat().st_size / (1024 * 1024), 2)
            mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

            results.append({
                "events": target,
                "db_size_mb": db_mb,
                "insert_stage_sec": round(ins_sec, 2),
                "pagination_100_ms": round(page_ms, 2),
                "filtered_count_ms": round(filt_ms, 2),
                "matched_connected": int(cnt_med),
                "rss_mb": mem_mb,
                "page_rows": len(page),
            })

        t_b = time.perf_counter()
        bak_path, _digest = backup_database(db_path, tmp / "backups")
        bak_sec = round(time.perf_counter() - t_b, 2)
        db.close()

        t_r = time.perf_counter()
        restore_database(bak_path, tmp / "restored.db", verify_checksum=True)
        res_sec = round(time.perf_counter() - t_r, 2)

    return {"levels": results, "backup_1m_sec": bak_sec, "restore_1m_sec": res_sec}


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
