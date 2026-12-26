"""Hardware & configuration change management (scoped maintenance approvals — never approves whole baselines)."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database


class ChangeManagement:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS change_requests (
                change_id TEXT PRIMARY KEY,
                asset_id TEXT NOT NULL,
                requested_change TEXT NOT NULL,
                approved_components_json TEXT NOT NULL,
                previous_state TEXT,
                expected_state TEXT,
                starts_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                reason TEXT,
                status TEXT NOT NULL DEFAULT 'approved',
                created_at TEXT NOT NULL
            );
            """
        )

    def create_change_request(
        self,
        asset_id: str,
        requested_change: str,
        approved_components: list[str],
        *,
        approved_by: str,
        starts_at: Optional[str] = None,
        expires_at: str = "2099-12-31T23:59:59Z",
        previous_state: str = "",
        expected_state: str = "",
        reason: str = "",
    ) -> str:
        if not approved_by.strip():
            raise ValueError("Approving administrator is required.")
        if not approved_components:
            raise ValueError("Explicit list of approved components is required; cannot approve an entire baseline blindly.")
        cid = f"CHG-{str(uuid.uuid4())[:8].upper()}"
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO change_requests (
                change_id, asset_id, requested_change, approved_components_json,
                previous_state, expected_state, starts_at, expires_at,
                approved_by, reason, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?)
            """,
            (
                cid, asset_id, requested_change, json.dumps(approved_components),
                previous_state, expected_state, starts_at or now, expires_at,
                approved_by.strip(), reason, now,
            ),
        )
        return cid

    def matches_approved_change(self, asset_id: str, component_id: str, at_iso: Optional[str] = None) -> Optional[str]:
        """Return matching change_id ONLY if component is explicitly listed AND window is active."""
        ts = at_iso or utc_now_iso()
        rows = self.db.fetch_all(
            "SELECT change_id, approved_components_json FROM change_requests WHERE asset_id = ? AND status = 'approved' AND starts_at <= ? AND expires_at >= ?",
            (asset_id, ts, ts),
        )
        for r in rows:
            comps = json.loads(r["approved_components_json"] or "[]")
            if component_id in comps:
                return r["change_id"]
        return None
