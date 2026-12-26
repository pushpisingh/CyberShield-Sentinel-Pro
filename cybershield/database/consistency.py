"""Read-only database state consistency diagnostic for canonical devices and sessions."""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database


def ensure_event_session_links_table(db: Database) -> None:
    """Create backward-compatible event→(device, session, endpoint, action, run, cycle) link table without altering signed event rows."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS event_session_links (
            event_uuid TEXT PRIMARY KEY,
            device_uuid TEXT NOT NULL,
            session_uuid TEXT NOT NULL,
            endpoint_id TEXT NOT NULL,
            action TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            test_run_uuid TEXT,
            cycle_uuid TEXT
        );
        """
    )
    cols = {str(r["name"]) for r in db.fetch_all("PRAGMA table_info(event_session_links)")}
    if "test_run_uuid" not in cols:
        db.execute("ALTER TABLE event_session_links ADD COLUMN test_run_uuid TEXT")
    if "cycle_uuid" not in cols:
        db.execute("ALTER TABLE event_session_links ADD COLUMN cycle_uuid TEXT")
    db.execute("CREATE INDEX IF NOT EXISTS idx_evlink_session ON event_session_links(session_uuid);")


def record_event_session_link(
    db: Database,
    event_uuid: str,
    device_uuid: str,
    session_uuid: str,
    endpoint_id: str,
    action: str,
    *,
    test_run_uuid: Optional[str] = None,
    cycle_uuid: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> None:
    """Atomically bind a committed Stage A event UUID to its canonical device, session, endpoint, action, run & cycle."""
    sql = """
        INSERT OR REPLACE INTO event_session_links
            (event_uuid, device_uuid, session_uuid, endpoint_id, action, recorded_at, test_run_uuid, cycle_uuid)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (event_uuid, device_uuid, session_uuid, endpoint_id, action, utc_now_iso(), test_run_uuid, cycle_uuid)
    if conn is not None:
        conn.execute(sql, params)
    else:
        db.execute(sql, params)


def update_event_link_run_cycle(
    db: Database,
    event_uuids: list[str],
    *,
    test_run_uuid: str,
    cycle_uuid: str,
) -> None:
    """Atomically bind exactly two ordered event_session_links rows to a run & cycle (F31).

    Checks conflicting ownership, allows idempotent retries of the identical pair,
    and rolls back both updates if either row is missing, conflicting, or fails to write.
    Never modifies signed `security_events` rows.
    """
    clean_ids = [str(e or "").strip() for e in event_uuids]
    run_id = str(test_run_uuid or "").strip()
    cyc_id = str(cycle_uuid or "").strip()
    if len(clean_ids) != 2 or not all(clean_ids) or clean_ids[0] == clean_ids[1]:
        raise ValueError("INVALID_LINK_EVENT_PAIR")
    if not run_id or not cyc_id:
        raise ValueError("MISSING_RUN_OR_CYCLE_ID")

    with db.transaction() as conn:
        for ev_id in clean_ids:
            row = conn.execute(
                "SELECT test_run_uuid, cycle_uuid FROM event_session_links WHERE event_uuid = ?",
                (ev_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"EVENT_LINK_MISSING:{ev_id}")
            cur_run = str(row["test_run_uuid"] or "").strip()
            cur_cyc = str(row["cycle_uuid"] or "").strip()
            if (cur_run and cur_run != run_id) or (cur_cyc and cur_cyc != cyc_id):
                raise ValueError(f"EVENT_LINK_OWNERSHIP_CONFLICT:{ev_id}")
        for ev_id in clean_ids:
            cur = conn.execute(
                "UPDATE event_session_links SET test_run_uuid = ?, cycle_uuid = ? WHERE event_uuid = ?",
                (run_id, cyc_id, ev_id),
            )
            if cur.rowcount != 1:
                raise RuntimeError(f"EVENT_LINK_UPDATE_FAILED:{ev_id}")


def check_device_session_consistency(db: Database) -> dict[str, Any]:
    """Detect inconsistent device/session pairs without mutating historical evidence."""
    connected_no_session = [
        dict(r)
        for r in db.fetch_all(
            """
            SELECT d.device_uuid, d.name, d.hardware_class, d.last_observed
            FROM hardware_devices d
            WHERE d.connected = 1
              AND d.hardware_class NOT IN ('cpu', 'motherboard', 'bios', 'uefi', 'ram', 'secure_boot', 'tpm', 'chassis_intrusion')
              AND NOT EXISTS (
                  SELECT 1 FROM device_sessions s
                  WHERE s.device_uuid = d.device_uuid AND s.disconnected_at IS NULL
              )
            """
        )
    ]
    disconnected_with_open_session = [
        dict(r)
        for r in db.fetch_all(
            """
            SELECT s.session_uuid, s.device_uuid, s.connected_at, d.name
            FROM device_sessions s
            JOIN hardware_devices d ON d.device_uuid = s.device_uuid
            WHERE s.disconnected_at IS NULL AND d.connected = 0
            """
        )
    ]
    multi_open_sessions = [
        dict(r)
        for r in db.fetch_all(
            """
            SELECT device_uuid, COUNT(*) AS open_count
            FROM device_sessions
            WHERE disconnected_at IS NULL
            GROUP BY device_uuid
            HAVING COUNT(*) > 1
            """
        )
    ]
    negative_durations = [
        dict(r)
        for r in db.fetch_all(
            "SELECT session_uuid, device_uuid, connected_at, disconnected_at, duration_seconds FROM device_sessions WHERE duration_seconds IS NOT NULL AND duration_seconds < 0"
        )
    ]
    ok = not (connected_no_session or disconnected_with_open_session or multi_open_sessions or negative_durations)
    return {
        "ok": ok,
        "connected_without_open_session": connected_no_session,
        "disconnected_with_open_session": disconnected_with_open_session,
        "multiple_open_sessions": multi_open_sessions,
        "negative_durations": negative_durations,
    }
