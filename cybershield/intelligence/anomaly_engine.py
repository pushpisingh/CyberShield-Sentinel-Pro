"""Lightweight local statistical behavioral anomaly engine (no GPU, no LLM, no cloud)."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from cybershield.core.time_utils import parse_iso, to_iso, utc_now
from cybershield.database.connection import Database


class AnomalyEngine:
    """Analyzes historical windows (7/30/90 days) and reports sample size + confidence honestly."""

    MIN_SAMPLES = 15

    def __init__(self, db: Database) -> None:
        self.db = db

    def analyze(self, window_days: int = 30) -> dict[str, Any]:
        cutoff = to_iso(utc_now() - timedelta(days=max(1, window_days)))
        rows = self.db.fetch_all(
            "SELECT event_type, device_uuid, asset_name, timestamp, severity FROM security_events WHERE timestamp >= ? ORDER BY timestamp ASC",
            (cutoff,),
        )
        sample_size = len(rows)
        if sample_size < self.MIN_SAMPLES:
            return {
                "window_days": window_days,
                "sample_size": sample_size,
                "confidence": round(sample_size / self.MIN_SAMPLES * 0.4, 2),
                "sufficient_evidence": False,
                "findings": [],
                "note": f"Insufficient historical observations ({sample_size}/{self.MIN_SAMPLES}) to infer behavioral anomalies.",
            }

        hour_counts: Counter[int] = Counter()
        type_counts: Counter[str] = Counter()
        gap_count = 0
        for r in rows:
            dt = parse_iso(r["timestamp"])
            if dt:
                hour_counts[dt.astimezone().hour] += 1
            type_counts[r["event_type"]] += 1
            if r["event_type"] == "MONITORING_GAP":
                gap_count += 1

        findings: list[dict[str, Any]] = []
        if gap_count >= 3:
            findings.append({
                "kind": "repeated_monitoring_gaps",
                "summary": f"{gap_count} monitoring gap events recorded in the last {window_days} days.",
                "sample_size": sample_size,
                "confidence": 0.75,
            })

        cfg_changes = type_counts.get("ROUTER_CONFIGURATION_CHANGED", 0)
        if cfg_changes >= 3:
            findings.append({
                "kind": "frequent_config_changes",
                "summary": f"{cfg_changes} router/infrastructure configuration changes observed in {window_days} days.",
                "sample_size": sample_size,
                "confidence": 0.7,
            })

        return {
            "window_days": window_days,
            "sample_size": sample_size,
            "confidence": min(0.9, round(0.45 + sample_size / 200.0, 2)),
            "sufficient_evidence": True,
            "hourly_activity": dict(sorted(hour_counts.items())),
            "event_type_distribution": dict(type_counts.most_common(12)),
            "findings": findings,
            "note": "Statistical indicators are NOT confirmed malware or tampering detections.",
        }
