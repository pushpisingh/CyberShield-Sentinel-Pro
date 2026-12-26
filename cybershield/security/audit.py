"""Tamper-evident administrative audit logger backed by HMAC-SHA256 hash chaining."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.security.crypto import canonical_json, hmac_sha256
from cybershield.security.secrets import redact_dict


class AuditLogger:
    """Appends chained audit records to the `administrative_audit` SQLite table."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db: Any, hmac_key: bytes) -> None:
        self._db = db
        self._hmac_key = hmac_key

    def _compute_hash(self, prev_hash: str, payload: dict[str, Any]) -> str:
        blob = prev_hash.encode("ascii") + b"|" + canonical_json(payload)
        return hmac_sha256(self._hmac_key, blob)

    def record(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> str:
        audit_id = str(uuid.uuid4())
        ts = utc_now_iso()
        safe_details = redact_dict(details or {})
        last_row = self._db.fetch_one(
            "SELECT record_hash FROM administrative_audit ORDER BY id DESC LIMIT 1"
        )
        prev_hash = last_row["record_hash"] if last_row and last_row["record_hash"] else self.GENESIS_HASH
        payload = {
            "audit_uuid": audit_id,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "target_type": target_type,
            "target_id": target_id or "",
            "details": safe_details,
        }
        record_hash = self._compute_hash(prev_hash, payload)
        self._db.execute(
            """
            INSERT INTO administrative_audit
                (audit_uuid, timestamp, actor, action, target_type, target_id, details_json, prev_hash, record_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                ts,
                actor,
                action,
                target_type,
                target_id,
                json.dumps(safe_details, sort_keys=True),
                prev_hash,
                record_hash,
            ),
        )
        return audit_id

    def verify_chain(self) -> tuple[bool, int, Optional[str]]:
        """Verify HMAC-SHA256 hash chain continuity across all audit entries."""
        rows = self._db.fetch_all(
            "SELECT * FROM administrative_audit ORDER BY id ASC"
        )
        prev_hash = self.GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != prev_hash:
                return False, len(rows), f"Chain break at audit_uuid={row['audit_uuid']}"
            payload = {
                "audit_uuid": row["audit_uuid"],
                "timestamp": row["timestamp"],
                "actor": row["actor"],
                "action": row["action"],
                "target_type": row["target_type"],
                "target_id": row["target_id"] or "",
                "details": json.loads(row["details_json"] or "{}"),
            }
            expected = self._compute_hash(prev_hash, payload)
            if row["record_hash"] != expected:
                return False, len(rows), f"Hash mismatch at audit_uuid={row['audit_uuid']}"
            prev_hash = row["record_hash"]
        return True, len(rows), None
