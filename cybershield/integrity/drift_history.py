"""Continuous Hardware Drift History engine preserving approved, previous, and current states."""

from __future__ import annotations

import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database


class DriftHistoryManager:
    """Persists chronological hardware drift items without ever overwriting approved baselines."""

    CLASSIFICATIONS = (
        "Newly added",
        "Removed",
        "Replaced",
        "Modified",
        "Restored",
        "Expected maintenance",
        "Unavailable evidence",
        "Requires inspection",
    )

    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS hardware_drift_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                drift_uuid TEXT NOT NULL UNIQUE,
                endpoint_id TEXT NOT NULL,
                component TEXT NOT NULL,
                field_name TEXT NOT NULL,
                original_approved TEXT,
                previous_observed TEXT,
                current_observed TEXT,
                classification TEXT NOT NULL,
                first_observed_at TEXT NOT NULL,
                last_observed_at TEXT NOT NULL,
                repeat_count INTEGER NOT NULL DEFAULT 1,
                maintenance_ticket TEXT,
                investigation_status TEXT NOT NULL DEFAULT 'Open'
            );
            """
        )

    def record_drift(
        self,
        endpoint_id: str,
        component: str,
        field_name: str,
        *,
        original_approved: Optional[str],
        previous_observed: Optional[str],
        current_observed: Optional[str],
        classification: str,
        maintenance_ticket: Optional[str] = None,
    ) -> str:
        now = utc_now_iso()
        existing = self.db.fetch_one(
            """
            SELECT drift_uuid, repeat_count FROM hardware_drift_history
            WHERE endpoint_id = ? AND component = ? AND field_name = ?
              AND COALESCE(current_observed,'') = ? AND investigation_status != 'Resolved'
            ORDER BY id DESC LIMIT 1
            """,
            (endpoint_id, component, field_name, current_observed or ""),
        )
        if existing:
            self.db.execute(
                "UPDATE hardware_drift_history SET last_observed_at = ?, repeat_count = ? WHERE drift_uuid = ?",
                (now, int(existing["repeat_count"]) + 1, existing["drift_uuid"]),
            )
            return existing["drift_uuid"]

        d_uuid = str(uuid.uuid4())
        self.db.execute(
            """
            INSERT INTO hardware_drift_history (
                drift_uuid, endpoint_id, component, field_name, original_approved,
                previous_observed, current_observed, classification, first_observed_at,
                last_observed_at, repeat_count, maintenance_ticket, investigation_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'Open')
            """,
            (
                d_uuid, endpoint_id, component, field_name, original_approved,
                previous_observed, current_observed, classification, now, now, maintenance_ticket,
            ),
        )
        return d_uuid

    def list_drift(self, endpoint_id: Optional[str] = None, limit: int = 200) -> list[dict[str, Any]]:
        if endpoint_id:
            rows = self.db.fetch_all(
                "SELECT * FROM hardware_drift_history WHERE endpoint_id = ? ORDER BY last_observed_at DESC LIMIT ?",
                (endpoint_id, limit),
            )
        else:
            rows = self.db.fetch_all(
                "SELECT * FROM hardware_drift_history ORDER BY last_observed_at DESC LIMIT ?", (limit,)
            )
        return [dict(r) for r in rows]
