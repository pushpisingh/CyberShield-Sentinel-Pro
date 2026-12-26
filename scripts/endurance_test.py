"""COLLECTOR_SMOKE_TEST — Simplified run_once() loop smoke check (use scripts/agent_endurance_runner.py for compiled CyberShield-Agent.exe endurance)."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import threading
import time
from pathlib import Path

import psutil

from cybershield.collectors.base import BaseHardwareCollector
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.services.agent import MonitoringAgent


def run_endurance(duration_sec: float = 10.0, sample_interval: float = 2.0) -> dict:
    proc = psutil.Process(os.getpid())
    with tempfile.TemporaryDirectory(prefix="cs_endurance_") as tmp:
        cfg = AppConfig(data_dir=tmp, endpoint_name="ENDURANCE-HOST", inventory_poll_interval_sec=10)
        db = Database(cfg.db_path, hmac_key=b"e" * 32)
        agent = MonitoringAgent(cfg, db, collector=BaseHardwareCollector("ENDURANCE-HOST"), enable_native_listener=False)
        samples: list[dict] = []
        t0 = time.monotonic()
        while (time.monotonic() - t0) < duration_sec:
            agent.run_once()
            samples.append({
                "elapsed_s": round(time.monotonic() - t0, 2),
                "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
                "cpu_pct": proc.cpu_percent(interval=None),
                "threads": threading.active_count(),
                "events": db.fetch_scalar("SELECT COUNT(*) FROM security_events"),
            })
            remaining = duration_sec - (time.monotonic() - t0)
            if remaining > 0:
                time.sleep(min(sample_interval, remaining))
        db.close()

    rss_vals = [s["rss_mb"] for s in samples]
    cpu_vals = [s["cpu_pct"] for s in samples]
    return {
        "actual_duration_sec": round(time.monotonic() - t0, 2),
        "samples": len(samples),
        "avg_rss_mb": round(sum(rss_vals) / max(1, len(rss_vals)), 2),
        "peak_rss_mb": max(rss_vals, default=0.0),
        "rss_growth_mb": round((rss_vals[-1] - rss_vals[0]) if len(rss_vals) >= 2 else 0.0, 2),
        "avg_cpu_pct": round(sum(cpu_vals) / max(1, len(cpu_vals)), 2),
        "peak_cpu_pct": max(cpu_vals, default=0.0),
        "final_threads": samples[-1]["threads"] if samples else 0,
        "possible_memory_leak": (len(rss_vals) >= 2 and (rss_vals[-1] - rss_vals[0]) > 25.0),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seconds", type=float, default=10.0)
    args = p.parse_args()
    print(json.dumps(run_endurance(duration_sec=args.seconds), indent=2))
