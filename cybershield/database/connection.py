"""Thread-safe SQLite WAL database connection with coordinated writer lock and HMAC event chain."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.migrations.v2_sprint2 import apply_migrations
from cybershield.database.migrations.v3_sprint9 import apply_migrations_v3
from cybershield.database.schema import SCHEMA_SQL, SCHEMA_VERSION
from cybershield.security.crypto import canonical_json, hmac_sha256


class Database:
    """Coordinated SQLite WAL database manager supporting concurrent readers and serialized writes."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: Path | str, hmac_key: Optional[bytes] = None) -> None:
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._conn_lock = threading.Lock()
        self._all_conns: set[sqlite3.Connection] = set()
        self._closed = False
        self._local = threading.local()
        self._hmac_key = hmac_key
        # Persistent connection when using :memory: so tables stay alive across threads/calls
        self._memory_conn: Optional[sqlite3.Connection] = None
        if str(self.db_path) == ":memory:":
            self._memory_conn = self._create_connection()
        self.initialize()

    def _create_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,  # explicit transactions
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 10000;")
        if str(self.db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA cache_size = -16000;")  # ~16 MB cache
        with self._conn_lock:
            self._all_conns.add(conn)
        return conn

    def get_connection(self) -> sqlite3.Connection:
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot use Database after close().")
        if self._memory_conn is not None:
            return self._memory_conn
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._create_connection()
            self._local.conn = conn
        return conn

    def close_thread_connection(self) -> None:
        """Close only the current worker thread's SQLite connection (prevents unbounded growth)."""
        if self._memory_conn is not None:
            return
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            self._local.conn = None
            with self._conn_lock:
                self._all_conns.discard(conn)
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def active_connection_count(self) -> int:
        with self._conn_lock:
            return len(self._all_conns)

    def close(self) -> None:
        """Deterministically close EVERY SQLite connection opened across main and worker threads."""
        with self._conn_lock:
            self._closed = True
            conns = list(self._all_conns)
            self._all_conns.clear()
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        self._memory_conn = None
        if hasattr(self._local, "conn"):
            self._local.conn = None

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def initialize(self) -> None:
        with self._write_lock:
            conn = self.get_connection()
            conn.executescript(SCHEMA_SQL)
            row = conn.execute("SELECT MAX(version) AS v FROM database_migrations").fetchone()
            current_v = row["v"] if row and row["v"] is not None else 0
            if current_v < SCHEMA_VERSION:
                conn.execute(
                    "INSERT OR REPLACE INTO database_migrations (version, description, applied_at) VALUES (?, ?, ?)",
                    (SCHEMA_VERSION, "Initial CyberShield Sentinel Pro 36-table schema", utc_now_iso()),
                )
            apply_migrations(conn)
            apply_migrations_v3(conn)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            conn = self.get_connection()
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        with self._write_lock:
            conn = self.get_connection()
            cur = conn.execute(sql, params)
            return cur.lastrowid if cur.lastrowid is not None else 0

    def executemany(self, sql: str, seq_params: Sequence[Sequence[Any]]) -> int:
        with self._write_lock:
            conn = self.get_connection()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.executemany(sql, seq_params)
                conn.execute("COMMIT")
                return cur.rowcount
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        conn = self.get_connection()
        return conn.execute(sql, params).fetchone()

    def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        conn = self.get_connection()
        return conn.execute(sql, params).fetchall()

    def fetch_scalar(self, sql: str, params: Sequence[Any] = (), default: Any = 0) -> Any:
        row = self.fetch_one(sql, params)
        if row is None or row[0] is None:
            return default
        return row[0]

    def integrity_check(self) -> tuple[bool, str]:
        row = self.fetch_one("PRAGMA integrity_check;")
        msg = str(row[0]) if row else "unknown"
        return (msg.lower() == "ok"), msg

    def set_setting(self, key: str, value: Any) -> None:
        self.execute(
            """
            INSERT INTO application_settings (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(value), utc_now_iso()),
        )

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.fetch_one("SELECT value_json FROM application_settings WHERE key = ?", (key,))
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except (ValueError, TypeError):
            return default

    def append_event(
        self,
        event_uuid: str,
        event_type: str,
        endpoint_id: str,
        summary: str,
        *,
        device_uuid: Optional[str] = None,
        asset_name: Optional[str] = None,
        timestamp: Optional[str] = None,
        certainty: str = "verified_fact",
        source: str = "collector",
        severity: str = "Informational",
        details: Optional[dict[str, Any]] = None,
        dedup_key: Optional[str] = None,
    ) -> str:
        """Append a tamper-evident event row linked via HMAC-SHA256 when key is configured."""
        ts = timestamp or utc_now_iso()
        det = details or {}
        with self._write_lock:
            prev_row = self.fetch_one("SELECT record_hash FROM security_events ORDER BY id DESC LIMIT 1")
            prev_hash = prev_row["record_hash"] if prev_row and prev_row["record_hash"] else self.GENESIS_HASH
            record_hash = None
            if self._hmac_key is not None:
                payload = {
                    "event_uuid": event_uuid,
                    "event_type": event_type,
                    "endpoint_id": endpoint_id,
                    "device_uuid": device_uuid or "",
                    "timestamp": ts,
                    "certainty": certainty,
                    "severity": severity,
                    "summary": summary,
                    "details": det,
                }
                record_hash = hmac_sha256(self._hmac_key, prev_hash.encode("ascii") + b"|" + canonical_json(payload))
            self.execute(
                """
                INSERT INTO security_events
                    (event_uuid, event_type, endpoint_id, device_uuid, asset_name, timestamp,
                     certainty, source, severity, summary, details_json, dedup_key, prev_hash, record_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_uuid, event_type, endpoint_id, device_uuid, asset_name, ts,
                    certainty, source, severity, summary, json.dumps(det, sort_keys=True),
                    dedup_key, prev_hash if record_hash else None, record_hash,
                ),
            )
        return event_uuid

    def verify_event_chain(self) -> tuple[bool, int, Optional[str]]:
        if self._hmac_key is None:
            return False, 0, "HMAC key unavailable"
        rows = self.fetch_all("SELECT * FROM security_events WHERE record_hash IS NOT NULL ORDER BY id ASC")
        prev_hash = self.GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != prev_hash:
                return False, len(rows), f"Chain break at event_uuid={row['event_uuid']}"
            payload = {
                "event_uuid": row["event_uuid"],
                "event_type": row["event_type"],
                "endpoint_id": row["endpoint_id"],
                "device_uuid": row["device_uuid"] or "",
                "timestamp": row["timestamp"],
                "certainty": row["certainty"],
                "severity": row["severity"],
                "summary": row["summary"],
                "details": json.loads(row["details_json"] or "{}"),
            }
            expected = hmac_sha256(self._hmac_key, prev_hash.encode("ascii") + b"|" + canonical_json(payload))
            if row["record_hash"] != expected:
                return False, len(rows), f"Hash mismatch at event_uuid={row['event_uuid']}"
            prev_hash = row["record_hash"]
        return True, len(rows), None
