"""Optional authorized read-only infrastructure connectors (disabled by default)."""

from __future__ import annotations

import importlib.util
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.audit import AuditLogger
from cybershield.security.validation import validate_ip_or_empty

SUPPORTED_PROTOCOLS = ("offline_import", "snmpv3", "netconf", "restconf", "vendor_api", "log_import")

_PROTOCOL_DRIVER_MODULES: dict[str, tuple[str, ...]] = {
    "snmpv3": ("pysnmp",),
    "netconf": ("ncclient",),
    "restconf": ("requests",),
    "vendor_api": ("requests",),
}


class ConnectorRegistry:
    """Manages explicitly enrolled read-only infrastructure connectors.

    All live connectors remain DISABLED until explicitly enrolled and enabled.
    Never modifies device configuration, never guesses credentials, and reports
    exact integration readiness codes instead of a single generic error.
    """

    def __init__(self, db: Database, audit: Optional[AuditLogger] = None) -> None:
        self.db = db
        self.audit = audit

    def register_connector(
        self,
        infra_uuid: str,
        protocol: str,
        management_address: Optional[str] = None,
        *,
        port: Optional[int] = None,
        credential_ref: Optional[str] = None,
        timeout_sec: int = 10,
        poll_interval_sec: int = 300,
        enabled: bool = False,
        actor: str = "local-admin",
    ) -> str:
        proto = protocol.lower().strip()
        if proto not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported connector protocol: {protocol}")
        if proto not in ("offline_import", "log_import"):
            if not management_address or not validate_ip_or_empty(management_address):
                raise ValueError("A valid IP management address is required for live read-only connectors.")
            if not credential_ref:
                raise ValueError("A credential reference identifier (never a raw password) is required.")

        conn_uuid = str(uuid.uuid4())
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO infrastructure_connectors (
                connector_uuid, infra_uuid, protocol, management_address, port, credential_ref,
                read_only, enabled, timeout_sec, poll_interval_sec, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
            """,
            (
                conn_uuid, infra_uuid, proto, management_address, port, credential_ref,
                1 if enabled else 0, max(2, int(timeout_sec)), max(30, int(poll_interval_sec)), now,
            ),
        )
        if self.audit:
            self.audit.record(
                actor, "connector_registered", "infrastructure_connector", conn_uuid,
                {"infra_uuid": infra_uuid, "protocol": proto, "enabled": enabled, "read_only": True},
            )
        return conn_uuid

    def fetch_snapshot_read_only(self, connector_uuid: str) -> dict[str, Any]:
        """Return honest connector state (`OFFLINE_IMPORT_SUPPORTED`, `CONFIGURATION_REQUIRED`,
        `DEPENDENCY_UNAVAILABLE`, `LIVE_COLLECTION_NOT_IMPLEMENTED`, or `DISABLED`).
        """
        row = self.db.fetch_one("SELECT * FROM infrastructure_connectors WHERE connector_uuid = ?", (connector_uuid,))
        if not row:
            raise LookupError("Connector not found.")
        if not row["enabled"]:
            return {
                "ok": False,
                "status": "DISABLED",
                "message": "Connector is disabled by default until explicitly enabled by an administrator.",
            }
        now = utc_now_iso()
        proto = str(row["protocol"]).lower()
        if proto in ("offline_import", "log_import"):
            return {
                "ok": True,
                "status": "OFFLINE_IMPORT_SUPPORTED",
                "message": "Use the authorized offline configuration export import workflow for this asset.",
            }
        if not row["management_address"] or not row["credential_ref"]:
            msg = f"Live read-only '{proto}' connector requires management address and credential reference."
            self.db.execute(
                "UPDATE infrastructure_connectors SET last_attempt_at = ?, last_error = ? WHERE connector_uuid = ?",
                (now, msg, connector_uuid),
            )
            return {"ok": False, "status": "CONFIGURATION_REQUIRED", "message": msg}

        deps = _PROTOCOL_DRIVER_MODULES.get(proto, ())
        missing = [d for d in deps if importlib.util.find_spec(d) is None]
        if missing:
            msg = (
                f"Optional runtime driver(s) unavailable for '{proto}': {', '.join(missing)}. "
                "Authorized offline export import remains available."
            )
            self.db.execute(
                "UPDATE infrastructure_connectors SET last_attempt_at = ?, last_error = ? WHERE connector_uuid = ?",
                (now, msg, connector_uuid),
            )
            return {"ok": False, "status": "DEPENDENCY_UNAVAILABLE", "missing_dependencies": missing, "message": msg}

        msg = (
            f"Live read-only '{proto}' polling adapter is not yet implemented for this vendor/protocol; "
            "offline export import remains supported."
        )
        self.db.execute(
            "UPDATE infrastructure_connectors SET last_attempt_at = ?, last_error = ? WHERE connector_uuid = ?",
            (now, msg, connector_uuid),
        )
        return {"ok": False, "status": "LIVE_COLLECTION_NOT_IMPLEMENTED", "message": msg}

    def list_connectors(self, infra_uuid: Optional[str] = None) -> list[dict[str, Any]]:
        if infra_uuid:
            rows = self.db.fetch_all("SELECT * FROM infrastructure_connectors WHERE infra_uuid = ?", (infra_uuid,))
        else:
            rows = self.db.fetch_all("SELECT * FROM infrastructure_connectors ORDER BY created_at DESC")
        return [dict(r) for r in rows]
