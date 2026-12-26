"""Backward-compatible SQLite schema migration v2 -> v3 for Sprint 9 security integration."""

from __future__ import annotations

import sqlite3

from cybershield.core.time_utils import utc_now_iso

MIGRATION_V3_TABLES = """
CREATE TABLE IF NOT EXISTS admin_accounts (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret_blob BLOB,
    totp_protected INTEGER NOT NULL DEFAULT 0,
    recovery_hashes_json TEXT NOT NULL DEFAULT '[]',
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0.0,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES admin_accounts(username) ON DELETE CASCADE,
    role TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS totp_used_codes (
    username TEXT NOT NULL,
    counter INTEGER NOT NULL,
    used_at TEXT NOT NULL,
    PRIMARY KEY (username, counter)
);

CREATE TABLE IF NOT EXISTS security_settings_state (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signed_policy_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_uuid TEXT NOT NULL,
    version INTEGER NOT NULL,
    organization TEXT NOT NULL,
    scope TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    signature TEXT NOT NULL,
    content_json TEXT NOT NULL,
    status TEXT NOT NULL,  -- active | superseded | rejected
    reason TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    checkpoint_seq INTEGER NOT NULL,
    endpoint_id TEXT NOT NULL,
    storage_mode TEXT NOT NULL,  -- local | external_media | console
    location TEXT,
    event_count INTEGER NOT NULL,
    enrichment_count INTEGER NOT NULL,
    policy_version INTEGER NOT NULL DEFAULT 0,
    baseline_version INTEGER NOT NULL DEFAULT 0,
    app_version TEXT NOT NULL,
    monitoring_health TEXT NOT NULL DEFAULT 'unknown',
    payload_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    verified_status TEXT NOT NULL DEFAULT 'created',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_history (
    backup_uuid TEXT PRIMARY KEY,
    backup_path TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    verified_restore_at TEXT,
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dual_control_requests (
    request_uuid TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    changes_json TEXT NOT NULL,
    payload_sha256 TEXT,
    requester TEXT NOT NULL,
    approver TEXT,
    justification TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected | expired | executed
    execution_result TEXT,
    requested_at TEXT NOT NULL,
    decided_at TEXT,
    executed_at TEXT,
    expires_at TEXT NOT NULL
);
"""


def _ensure_column(conn: sqlite3.Connection, table: str, col: str, col_def: str) -> None:
    existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table});").fetchall()}
    if col not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def};")


def apply_migrations_v3(conn: sqlite3.Connection) -> int:
    """Apply Sprint 9 security integration tables idempotently (preserves all prior data)."""
    conn.executescript(MIGRATION_V3_TABLES)
    # Upgrade pre-existing dual_control_requests created by Sprint 8
    _ensure_column(conn, "dual_control_requests", "payload_sha256", "TEXT")
    _ensure_column(conn, "dual_control_requests", "execution_result", "TEXT")
    _ensure_column(conn, "dual_control_requests", "executed_at", "TEXT")

    conn.execute("CREATE INDEX IF NOT EXISTS idx_signed_policy_ver ON signed_policy_history(version DESC, id DESC);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_checkpoints_seq ON evidence_checkpoints(endpoint_id, checkpoint_seq DESC);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_backup_hist_ts ON backup_history(created_at DESC);")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dc_status ON dual_control_requests(status, requested_at DESC);")

    row = conn.execute("SELECT MAX(version) FROM database_migrations").fetchone()
    current = row[0] if row and row[0] is not None else 0
    if current < 3:
        conn.execute(
            "INSERT OR REPLACE INTO database_migrations (version, description, applied_at) VALUES (?, ?, ?)",
            (3, "Sprint 9: persistent RBAC, TOTP replay guard, signed policies, checkpoints, backup history, dual-control binding", utc_now_iso()),
        )
        return 3
    return int(current)
