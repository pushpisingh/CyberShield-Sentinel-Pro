"""Configurable local data retention pruning (never removes approved baselines)."""

from __future__ import annotations

from datetime import timedelta
from typing import Dict

from cybershield.core.time_utils import to_iso, utc_now
from cybershield.database.connection import Database


def apply_retention_policy(db: Database, retention_days: int = 365) -> Dict[str, int]:
    """Delete aged high-volume telemetry rows while preserving baselines, audits, and open alerts."""
    if retention_days <= 0:
        return {}
    cutoff = to_iso(utc_now() - timedelta(days=retention_days))
    deleted: Dict[str, int] = {}
    targets = [
        ("hardware_observations", "observed_at"),
        ("network_observations", "observed_at"),
        ("agent_health", "reported_at"),
        ("synchronization_queue", "synced_at"),
    ]
    for table, col in targets:
        if table == "synchronization_queue":
            sql = f"DELETE FROM {table} WHERE status = 'synced' AND {col} IS NOT NULL AND {col} < ?"
        else:
            sql = f"DELETE FROM {table} WHERE {col} < ?"
        with db._write_lock:
            cur = db.get_connection().execute(sql, (cutoff,))
            deleted[table] = cur.rowcount
    return deleted
