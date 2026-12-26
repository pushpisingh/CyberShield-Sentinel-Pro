"""Periodic reconciliation, suspend/resume recovery, and restart gap recording."""

from __future__ import annotations

import uuid
from typing import Callable, Optional

from cybershield.core.constants import Certainty, EventType, RiskSeverity
from cybershield.core.time_utils import seconds_between, utc_now_iso
from cybershield.database.connection import Database


class ReconciliationCoordinator:
    """Coordinates recovery scans after suspend/resume, service restarts, or native listener events."""

    def __init__(self, db: Database, endpoint_id: str, scan_callback: Callable[[], dict]) -> None:
        self.db = db
        self.endpoint_id = endpoint_id
        self._scan_callback = scan_callback
        self._last_heartbeat_iso: Optional[str] = None
        self.recovery_count = 0

    def record_gap(self, reason: str, detail: str, started_at: Optional[str] = None) -> str:
        now = utc_now_iso()
        ev_id = str(uuid.uuid4())
        self.db.append_event(
            event_uuid=ev_id,
            event_type=EventType.MONITORING_GAP.value,
            endpoint_id=self.endpoint_id,
            asset_name=reason,
            timestamp=now,
            certainty=Certainty.UNAVAILABLE.value,
            source="reconciliation",
            severity=RiskSeverity.MEDIUM.value if reason in ("queue_overflow", "collector_error") else RiskSeverity.LOW.value,
            summary=f"Monitoring gap ({reason}): {detail}",
            details={"reason": reason, "started_at": started_at, "recovered_at": now, "detail": detail},
        )
        return ev_id

    def handle_suspend(self) -> None:
        self._last_heartbeat_iso = utc_now_iso()
        self.record_gap("system_suspend", "Endpoint entered suspend/sleep; device changes during sleep cannot be timed precisely.", started_at=self._last_heartbeat_iso)

    def handle_resume(self) -> dict:
        now = utc_now_iso()
        dur = seconds_between(self._last_heartbeat_iso, now)
        self.db.append_event(
            event_uuid=str(uuid.uuid4()),
            event_type=EventType.MONITORING_RECOVERED.value,
            endpoint_id=self.endpoint_id,
            asset_name="system_resume",
            timestamp=now,
            certainty=Certainty.OBSERVED_CHANGE.value,
            source="reconciliation",
            severity=RiskSeverity.INFORMATIONAL.value,
            summary=f"Monitoring resumed after sleep ({round(dur or 0, 1)}s gap); running recovery reconciliation.",
            details={"sleep_duration_seconds": dur},
        )
        self.recovery_count += 1
        return self._scan_callback()

    def handle_startup_recovery(self, max_expected_gap_sec: float = 300.0) -> Optional[dict]:
        """Detect downtime between last agent_health row and restart; never invent missed timestamps."""
        row = self.db.fetch_one(
            "SELECT reported_at FROM agent_health WHERE endpoint_id = ? ORDER BY id DESC LIMIT 1",
            (self.endpoint_id,),
        )
        now = utc_now_iso()
        if row and row["reported_at"]:
            gap_s = seconds_between(row["reported_at"], now)
            if gap_s is not None and gap_s > max_expected_gap_sec:
                self.record_gap(
                    "service_restart_gap",
                    f"No monitoring heartbeat between {row['reported_at']} and {now} ({round(gap_s, 0)}s).",
                    started_at=row["reported_at"],
                )
        self._last_heartbeat_iso = now
        return None
