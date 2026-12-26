"""Idempotent connection session manager & filterable Hardware Connection Timeline."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import timedelta
from typing import Any, Optional

from cybershield.core.constants import Certainty
from cybershield.core.time_utils import seconds_between, to_iso, utc_now, utc_now_iso
from cybershield.database.connection import Database
from cybershield.hardware.event_origin import is_older_timestamp


class SessionManager:
    """Authoritative, idempotent session manager shared by MonitoringAgent & HardwareInventoryEngine."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def active_session(self, device_uuid: str, *, conn: Optional[sqlite3.Connection] = None) -> Optional[dict[str, Any]]:
        sql = (
            "SELECT id, session_uuid, connected_at, device_category FROM device_sessions "
            "WHERE device_uuid = ? AND disconnected_at IS NULL ORDER BY id DESC LIMIT 1"
        )
        row = conn.execute(sql, (device_uuid,)).fetchone() if conn is not None else self.db.fetch_one(sql, (device_uuid,))
        return dict(row) if row else None

    def active_session_uuid(self, device_uuid: str, *, conn: Optional[sqlite3.Connection] = None) -> Optional[str]:
        row = self.active_session(device_uuid, conn=conn)
        return str(row["session_uuid"]) if row else None

    def open_session(
        self,
        device_uuid: str,
        endpoint_id: str,
        *,
        connected_at: Optional[str] = None,
        source: str = "native_listener",
        certainty: str = Certainty.VERIFIED_FACT.value,
        device_name: Optional[str] = None,
        device_category: Optional[str] = None,
        manufacturer: Optional[str] = None,
        physical_port: Optional[str] = None,
        parent_device: Optional[str] = None,
        child_interfaces: Optional[str] = None,
        approval_status: str = "unreviewed",
        risk_score: int = 0,
        conn: Optional[sqlite3.Connection] = None,
    ) -> str:
        """Open a canonical session, OR update & return the existing open session (idempotent!)."""
        exec_fn = conn.execute if conn is not None else self.db.execute
        existing = self.active_session(device_uuid, conn=conn)
        if existing:
            exec_fn(
                """
                UPDATE device_sessions SET
                    device_name = COALESCE(?, device_name),
                    device_category = COALESCE(?, device_category),
                    manufacturer = COALESCE(?, manufacturer),
                    physical_port = COALESCE(?, physical_port),
                    parent_device = COALESCE(?, parent_device)
                WHERE id = ? AND disconnected_at IS NULL
                """,
                (device_name, device_category, manufacturer, physical_port, parent_device, existing["id"]),
            )
            return str(existing["session_uuid"])

        sess_uuid = str(uuid.uuid4())
        ts = connected_at or utc_now_iso()
        exec_fn(
            """
            INSERT INTO device_sessions (
                session_uuid, device_uuid, endpoint_id, connected_at, certainty, source,
                device_name, device_category, manufacturer, physical_port, parent_device,
                child_interfaces_json, approval_at_connect, risk_at_connect
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sess_uuid, device_uuid, endpoint_id, ts, certainty, source,
                device_name, device_category, manufacturer, physical_port, parent_device,
                child_interfaces or "[]", approval_status, int(risk_score),
            ),
        )
        return sess_uuid

    def close_session(
        self,
        device_uuid: str,
        disconnected_at: Optional[str] = None,
        *,
        expected_session_uuid: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[float]:
        """Conditionally & idempotently close the expected active open session for `device_uuid`.

        Returns duration seconds if closed, or None if no matching open session exists or
        `disconnected_at` is older than the open session's `connected_at` (never closes a newer session!).
        """
        ts = disconnected_at or utc_now_iso()
        if expected_session_uuid:
            sql = "SELECT id, session_uuid, connected_at FROM device_sessions WHERE device_uuid = ? AND session_uuid = ? AND disconnected_at IS NULL LIMIT 1"
            params: tuple[Any, ...] = (device_uuid, expected_session_uuid)
        else:
            sql = "SELECT id, session_uuid, connected_at FROM device_sessions WHERE device_uuid = ? AND disconnected_at IS NULL ORDER BY id DESC LIMIT 1"
            params = (device_uuid,)
        row = conn.execute(sql, params).fetchone() if conn is not None else self.db.fetch_one(sql, params)
        if not row:
            return None
        # Never close a newer connection session with an older removal/scan timestamp!
        if is_older_timestamp(ts, row["connected_at"]):
            return None
        dur = seconds_between(row["connected_at"], ts)
        if dur is not None and dur < 0:
            dur = 0.0
        upd_sql = "UPDATE device_sessions SET disconnected_at = ?, duration_seconds = ? WHERE id = ? AND session_uuid = ? AND disconnected_at IS NULL"
        upd_params = (ts, dur, row["id"], row["session_uuid"])
        if conn is not None:
            cur = conn.execute(upd_sql, upd_params)
            return dur if cur.rowcount == 1 else None
        self.db.execute(upd_sql, upd_params)
        return dur

    def query_timeline(
        self,
        *,
        period: str = "all",
        start_iso: Optional[str] = None,
        end_iso: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        category: Optional[str] = None,
        approval_status: Optional[str] = None,
        device_query: Optional[str] = None,
        limit: int = 300,
    ) -> list[dict[str, Any]]:
        now = utc_now()
        clauses: list[str] = []
        params: list[Any] = []

        if period == "today":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            clauses.append("s.connected_at >= ?")
            params.append(to_iso(start))
        elif period == "yesterday":
            end = now.replace(hour=0, minute=0, second=0, microsecond=0)
            start = end - timedelta(days=1)
            clauses.append("s.connected_at >= ? AND s.connected_at < ?")
            params.extend([to_iso(start), to_iso(end)])
        elif period == "7d":
            clauses.append("s.connected_at >= ?")
            params.append(to_iso(now - timedelta(days=7)))
        elif period == "30d":
            clauses.append("s.connected_at >= ?")
            params.append(to_iso(now - timedelta(days=30)))
        elif period == "custom":
            if start_iso:
                clauses.append("s.connected_at >= ?")
                params.append(start_iso)
            if end_iso:
                clauses.append("s.connected_at <= ?")
                params.append(end_iso)

        if endpoint_id:
            clauses.append("s.endpoint_id = ?")
            params.append(endpoint_id)
        if category:
            clauses.append("COALESCE(s.device_category, d.hardware_class) = ?")
            params.append(category)
        if approval_status:
            clauses.append("COALESCE(s.approval_at_connect, d.approval_status) = ?")
            params.append(approval_status)
        if device_query:
            q = f"%{device_query.strip()}%"
            clauses.append("(COALESCE(s.device_name, d.name) LIKE ? OR s.device_uuid LIKE ?)")
            params.extend([q, q])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT
                s.session_uuid,
                s.device_uuid,
                s.endpoint_id,
                COALESCE(s.device_name, d.name, 'Unknown Device') AS device_name,
                COALESCE(s.device_category, d.hardware_class, 'unknown') AS device_category,
                COALESCE(s.manufacturer, d.manufacturer) AS manufacturer,
                s.connected_at,
                s.disconnected_at,
                s.duration_seconds,
                COALESCE(s.physical_port, d.port_info) AS physical_port,
                COALESCE(s.parent_device, d.parent_device) AS parent_device,
                COALESCE(s.approval_at_connect, d.approval_status, 'unreviewed') AS approval_status,
                COALESCE(s.risk_at_connect, d.risk_score, 0) AS risk_score,
                s.certainty,
                s.source
            FROM device_sessions s
            LEFT JOIN hardware_devices d ON d.device_uuid = s.device_uuid
            {where}
            ORDER BY s.connected_at DESC
            LIMIT ?
        """
        params.append(int(limit))
        return [dict(r) for r in self.db.fetch_all(sql, params)]
