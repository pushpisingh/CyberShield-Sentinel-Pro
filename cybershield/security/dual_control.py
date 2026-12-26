"""Optional dual-administrator approval workflow with parameter-hash binding."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import canonical_json, compute_sha256


class DualControlManager:
    """Enforces two-person authorization for sensitive actions (optional for standalone personal use)."""

    def __init__(self, db: Database, audit: Optional[AuditLogger] = None) -> None:
        self.db = db
        self.audit = audit
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS dual_control_requests (
                request_uuid TEXT PRIMARY KEY,
                operation TEXT NOT NULL,
                changes_json TEXT NOT NULL,
                payload_sha256 TEXT,
                requester TEXT NOT NULL,
                approver TEXT,
                justification TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                execution_result TEXT,
                requested_at TEXT NOT NULL,
                decided_at TEXT,
                executed_at TEXT,
                expires_at TEXT NOT NULL
            );
            """
        )

    def submit(
        self,
        operation: str,
        changes: dict[str, Any],
        requester: str,
        justification: str,
        *,
        expires_at: str = "2099-12-31T23:59:59Z",
    ) -> str:
        req_id = str(uuid.uuid4())
        now = utc_now_iso()
        digest = compute_sha256(canonical_json({"operation": operation, "changes": changes}))
        self.db.execute(
            """
            INSERT INTO dual_control_requests
                (request_uuid, operation, changes_json, payload_sha256, requester, justification, status, requested_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (req_id, operation, json.dumps(changes, sort_keys=True), digest, requester.strip(), justification.strip(), now, expires_at),
        )
        if self.audit:
            self.audit.record(requester, "dual_control_requested", operation, req_id, {"justification": justification, "payload_sha256": digest})
        return req_id

    def decide(self, request_uuid: str, approver: str, *, approve: bool, now_iso: Optional[str] = None) -> dict[str, Any]:
        row = self.db.fetch_one("SELECT * FROM dual_control_requests WHERE request_uuid = ?", (request_uuid,))
        if not row:
            raise LookupError("Dual-control request not found.")
        if row["status"] != "pending":
            raise ValueError(f"Request is already finalized ({row['status']}).")
        ts = now_iso or utc_now_iso()
        if ts > row["expires_at"]:
            self.db.execute("UPDATE dual_control_requests SET status = 'expired', decided_at = ? WHERE request_uuid = ?", (ts, request_uuid))
            raise ValueError("Dual-control request has expired.")
        if approver.strip().lower() == str(row["requester"]).strip().lower():
            raise PermissionError("Self-approval forbidden: an independent administrator must authorize this request.")
        new_status = "approved" if approve else "rejected"
        self.db.execute(
            "UPDATE dual_control_requests SET approver = ?, status = ?, decided_at = ? WHERE request_uuid = ?",
            (approver.strip(), new_status, ts, request_uuid),
        )
        if self.audit:
            self.audit.record(approver, f"dual_control_{new_status}", row["operation"], request_uuid)
        return {"request_uuid": request_uuid, "status": new_status, "requester": row["requester"], "approver": approver.strip()}

    def verify_approved_binding(
        self,
        request_uuid: str,
        operation: str,
        changes: dict[str, Any],
        *,
        now_iso: Optional[str] = None,
    ) -> dict[str, Any]:
        """Confirm request is approved, unexpired, AND exact operation+parameters match approval digest."""
        row = self.db.fetch_one("SELECT * FROM dual_control_requests WHERE request_uuid = ?", (request_uuid,))
        if not row:
            raise LookupError("Dual-control request not found.")
        if row["status"] != "approved":
            raise PermissionError(f"Request is not approved (status={row['status']}).")
        ts = now_iso or utc_now_iso()
        if ts > row["expires_at"]:
            self.db.execute("UPDATE dual_control_requests SET status = 'expired' WHERE request_uuid = ?", (request_uuid,))
            raise PermissionError("Approved request has expired.")
        expected = compute_sha256(canonical_json({"operation": operation, "changes": changes}))
        recorded = row["payload_sha256"] or compute_sha256(canonical_json({"operation": row["operation"], "changes": json.loads(row["changes_json"])}))
        if expected != recorded or row["operation"] != operation:
            raise PermissionError("Operation parameters changed after approval; a new dual-control request is required.")
        return dict(row)

    def mark_executed(self, request_uuid: str, actor: str, result_summary: str) -> None:
        self.db.execute(
            "UPDATE dual_control_requests SET status = 'executed', execution_result = ?, executed_at = ? WHERE request_uuid = ?",
            (result_summary, utc_now_iso(), request_uuid),
        )
        if self.audit:
            self.audit.record(actor, "dual_control_executed", "dual_control", request_uuid, {"result": result_summary})

    def list_requests(self, status: Optional[str] = None) -> list[dict[str, Any]]:
        if status:
            rows = self.db.fetch_all("SELECT * FROM dual_control_requests WHERE status = ? ORDER BY requested_at DESC", (status,))
        else:
            rows = self.db.fetch_all("SELECT * FROM dual_control_requests ORDER BY requested_at DESC")
        return [dict(r) for r in rows]
