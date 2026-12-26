"""Backward-compatible SQLite schema migration v1 -> v2 (preserves all 36 tables and existing data)."""

from __future__ import annotations

import sqlite3

from cybershield.core.time_utils import utc_now_iso

MIGRATION_V2_TABLES = """
CREATE TABLE IF NOT EXISTS notification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notif_uuid TEXT NOT NULL UNIQUE,
    alert_uuid TEXT,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    endpoint_id TEXT,
    channel TEXT NOT NULL DEFAULT 'in_app',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS infrastructure_connectors (
    connector_uuid TEXT PRIMARY KEY,
    infra_uuid TEXT NOT NULL REFERENCES managed_infrastructure(infra_uuid) ON DELETE CASCADE,
    protocol TEXT NOT NULL,  -- offline_import | snmpv3 | netconf | restconf | vendor_api | log_import
    management_address TEXT,
    port INTEGER,
    credential_ref TEXT,
    read_only INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 0,
    timeout_sec INTEGER NOT NULL DEFAULT 10,
    poll_interval_sec INTEGER NOT NULL DEFAULT 300,
    last_attempt_at TEXT,
    last_success_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hardware_trust_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_uuid TEXT NOT NULL UNIQUE,
    asset_uuid TEXT NOT NULL,
    asset_name TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_severity TEXT NOT NULL,
    evidence_confidence REAL NOT NULL,
    verification_coverage REAL NOT NULL,
    parameters_json TEXT NOT NULL,
    recommended_action TEXT,
    assessed_at TEXT NOT NULL
);
"""

_DEVICE_SESSION_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("device_name", "TEXT"),
    ("device_category", "TEXT"),
    ("manufacturer", "TEXT"),
    ("physical_port", "TEXT"),
    ("parent_device", "TEXT"),
    ("child_interfaces_json", "TEXT DEFAULT '[]'"),
    ("approval_at_connect", "TEXT DEFAULT 'unreviewed'"),
    ("risk_at_connect", "INTEGER DEFAULT 0"),
)

_BASELINE_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("expires_at", "TEXT"),
    ("previous_baseline_uuid", "TEXT"),
)

_INSPECTION_EXTRA_COLS: tuple[tuple[str, str], ...] = (
    ("current_photo_path", "TEXT"),
    ("device_serial_number", "TEXT"),
    ("current_components_json", "TEXT DEFAULT '[]'"),
    ("recommended_action", "TEXT"),
)


def _ensure_columns(conn: sqlite3.Connection, table: str, cols: tuple[tuple[str, str], ...]) -> None:
    existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table});").fetchall()}
    for col_name, col_def in cols:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def};")


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Run all pending backward-compatible migrations idempotently."""
    conn.executescript(MIGRATION_V2_TABLES)
    _ensure_columns(conn, "device_sessions", _DEVICE_SESSION_EXTRA_COLS)
    _ensure_columns(conn, "trusted_baselines", _BASELINE_EXTRA_COLS)
    _ensure_columns(conn, "physical_inspections", _INSPECTION_EXTRA_COLS)

    conn.execute("CREATE INDEX IF NOT EXISTS idx_device_sessions_conn ON device_sessions(connected_at DESC);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_notif_hist_ts ON notification_history(created_at DESC);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_trust_assess_asset ON hardware_trust_assessments(asset_uuid, assessed_at DESC);")

    row = conn.execute("SELECT MAX(version) FROM database_migrations").fetchone()
    current = row[0] if row and row[0] is not None else 0
    if current < 2:
        conn.execute(
            "INSERT OR REPLACE INTO database_migrations (version, description, applied_at) VALUES (?, ?, ?)",
            (2, "Sprint 2: enriched sessions, notifications, connectors, trust assessments, inspection photos", utc_now_iso()),
        )
        return 2
    return int(current)
