"""PRODUCTION_EVENT_PROCESSING_BENCHMARK — Exercises the full MonitoringAgent + HardwareEventDispatcher + TwoStageEventPipeline + RuleEngine + SessionManager + HMAC chains."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from pathlib import Path

import psutil

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.services.agent import MonitoringAgent


class _StubCollector(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def run_production_benchmark(observations: int = 1000) -> dict:
    """Measure real end-to-end event processing throughput and persisted counts (isolated DB)."""
    proc = psutil.Process(os.getpid())
    with tempfile.TemporaryDirectory(prefix="cs_prod_bench_") as tmp:
        cfg = AppConfig(data_dir=tmp, endpoint_name="PROD-BENCH", notifications_enabled=False, event_queue_maxsize=4096)
        db = Database(cfg.db_path, hmac_key=b"b" * 32)
        agent = MonitoringAgent(cfg, db, collector=_StubCollector("PROD-BENCH"), enable_native_listener=False)
        agent.running = True
        agent.pipeline.start()
        agent.dispatcher.start()

        submitted = 0
        accepted = 0
        t0 = time.perf_counter()
        # Submit alternating arrival/removal cycles across distinct serial-numbered devices
        pairs = max(1, observations // 2)
        for i in range(pairs):
            inst = f"\\\\?\\USB#VID_0781&PID_5581#PB-{i:06d}#{{A5DCBF10-6530-11D2-901F-00C04FB951ED}}"
            n_arr = RawDeviceNotification(action="arrival", instance_id=inst, device_name=f"BenchUSB-{i % 64}", bus_type="USB")
            n_rem = RawDeviceNotification(action="removal", instance_id=inst, device_name=f"BenchUSB-{i % 64}", bus_type="USB")
            submitted += 1
            if agent.dispatcher.submit(n_arr):
                accepted += 1
            submitted += 1
            if agent.dispatcher.submit(n_rem):
                accepted += 1
            # Drain gently if queue fills so backpressure doesn't drop unnecessarily
            while agent.dispatcher.depth > 512:
                time.sleep(0.01)

        # Wait for dispatcher + Stage B pipeline queues to drain
        deadline = time.monotonic() + 120.0
        while (agent.dispatcher.depth > 0 or agent.pipeline.metrics()["queue_depth"] > 0) and time.monotonic() < deadline:
            time.sleep(0.05)
        agent.stop()
        elapsed = time.perf_counter() - t0

        ev_count = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events"))
        enr_count = int(db.fetch_scalar("SELECT COUNT(*) FROM event_enrichments"))
        sess_total = int(db.fetch_scalar("SELECT COUNT(*) FROM device_sessions"))
        sess_closed = int(db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL"))
        alerts = int(db.fetch_scalar("SELECT COUNT(*) FROM security_alerts"))
        ev_ok, _, ev_err = db.verify_event_chain()
        enr_ok, _, enr_err = agent.pipeline.verify_enrichment_chain()
        db.close()

    return {
        "benchmark_type": "PRODUCTION_EVENT_PROCESSING_BENCHMARK",
        "submitted_observations": submitted,
        "accepted_observations": accepted,
        "deduplicated_observations": agent.dispatcher.deduplicated_count,
        "dropped_events": agent.dispatcher.dropped_count,
        "persisted_security_events": ev_count,
        "enrichment_records": enr_count,
        "sessions_opened": sess_total,
        "sessions_closed": sess_closed,
        "alerts_created": alerts,
        "event_chain_ok": ev_ok,
        "event_chain_error": ev_err,
        "enrichment_chain_ok": enr_ok,
        "enrichment_chain_error": enr_err,
        "elapsed_sec": round(elapsed, 2),
        "observations_per_sec": round(accepted / max(0.001, elapsed), 1),
        "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--observations", type=int, default=1000)
    args = ap.parse_args()
    print(json.dumps(run_production_benchmark(args.observations), indent=2))
