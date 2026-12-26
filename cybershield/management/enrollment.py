"""Central LAN Management Console primitives (mTLS enrollment, revocation, event intake)."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.certificate_manager import CertificateManager


class EnrollmentManager:
    """Manages explicitly enrolled internal LAN agents with ECDSA mTLS certificates."""

    def __init__(self, db: Database, cert_manager: CertificateManager) -> None:
        self.db = db
        self.certs = cert_manager

    def enroll_agent(self, endpoint_id: str, hostname: str, group_uuid: Optional[str] = None) -> dict[str, str]:
        cert_path, key_path, serial_hex = self.certs.issue_cert(endpoint_id, is_server=False)
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO agent_enrollment
                (endpoint_id, hostname, cert_serial, cert_fingerprint, group_uuid, status, enrolled_at, last_heartbeat)
            VALUES (?, ?, ?, ?, ?, 'enrolled', ?, ?)
            ON CONFLICT(endpoint_id) DO UPDATE SET
                hostname = excluded.hostname,
                cert_serial = excluded.cert_serial,
                status = 'enrolled',
                revoked_at = NULL
            """,
            (endpoint_id, hostname, serial_hex, serial_hex, group_uuid, now, now),
        )
        return {
            "endpoint_id": endpoint_id,
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "ca_cert_path": str(self.certs.ca_cert_path),
            "cert_serial": serial_hex,
        }

    def revoke_agent(self, endpoint_id: str) -> None:
        self.db.execute(
            "UPDATE agent_enrollment SET status = 'revoked', revoked_at = ? WHERE endpoint_id = ?",
            (utc_now_iso(), endpoint_id),
        )

    def ingest_event_batch(self, endpoint_id: str, events: list[dict[str, Any]]) -> int:
        row = self.db.fetch_one("SELECT status FROM agent_enrollment WHERE endpoint_id = ?", (endpoint_id,))
        if not row or row["status"] != "enrolled":
            raise PermissionError(f"Endpoint '{endpoint_id}' is not enrolled or has been revoked.")
        accepted = 0
        for ev in events:
            ev_uuid = str(ev.get("event_uuid") or uuid.uuid4())
            exists = self.db.fetch_one("SELECT 1 FROM security_events WHERE event_uuid = ?", (ev_uuid,))
            if exists:
                continue
            self.db.append_event(
                event_uuid=ev_uuid,
                event_type=str(ev.get("event_type", "DEVICE_OBSERVED")),
                endpoint_id=endpoint_id,
                summary=str(ev.get("summary", "")),
                device_uuid=ev.get("device_uuid"),
                asset_name=ev.get("asset_name"),
                timestamp=ev.get("timestamp"),
                certainty=str(ev.get("certainty", "verified_fact")),
                source=str(ev.get("source", "remote_agent")),
                severity=str(ev.get("severity", "Informational")),
                details=ev.get("details") if isinstance(ev.get("details"), dict) else {},
            )
            accepted += 1
        self.db.execute(
            "UPDATE agent_enrollment SET last_heartbeat = ? WHERE endpoint_id = ?",
            (utc_now_iso(), endpoint_id),
        )
        return accepted

    def list_agents(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM agent_enrollment ORDER BY enrolled_at DESC")]
