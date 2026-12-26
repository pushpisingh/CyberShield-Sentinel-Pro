"""Cross-endpoint device correlation and local security incident correlation engine."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database


class CorrelationEngine:
    """Correlates related observations across devices/endpoints without claiming proof of compromise."""

    CASE_STATUSES = (
        "Open",
        "Under investigation",
        "Authorized maintenance",
        "Benign activity",
        "False positive",
        "Confirmed policy violation",
        "Resolved",
    )

    def __init__(self, db: Database) -> None:
        self.db = db

    def detect_cross_endpoint_movement(self) -> list[dict[str, Any]]:
        """Identify serial-bearing devices observed on multiple endpoints.

        Never assumes matching VID/PID identifies the same physical device, and never merges
        serial-less identical devices automatically.
        """
        rows = self.db.fetch_all(
            """
            SELECT serial_number, GROUP_CONCAT(DISTINCT endpoint_id) AS endpoints,
                   COUNT(DISTINCT endpoint_id) AS ep_count,
                   GROUP_CONCAT(DISTINCT hardware_class) AS classes,
                   GROUP_CONCAT(DISTINCT approval_status) AS approvals
            FROM hardware_devices
            WHERE serial_number IS NOT NULL AND TRIM(serial_number) != ''
              AND hardware_class NOT IN ('processor', 'bios_uefi', 'motherboard', 'ram')
            GROUP BY serial_number
            HAVING ep_count > 1
            """
        )
        findings: list[dict[str, Any]] = []
        for r in rows:
            eps = (r["endpoints"] or "").split(",")
            approvals = (r["approvals"] or "").split(",")
            findings.append({
                "serial_number": r["serial_number"],
                "endpoints": eps,
                "endpoint_count": int(r["ep_count"]),
                "hardware_classes": (r["classes"] or "").split(","),
                "restricted_involved": "restricted" in approvals,
                "confidence": 0.85,
                "requires_admin_confirmation": True,
                "note": "Cross-endpoint match uses exposed serial number only; confirm physical movement with owners.",
            })
        return findings

    def correlate_incidents(self, *, persist_cases: bool = False) -> list[dict[str, Any]]:
        """Group recent related security events into coherent investigation candidates."""
        events = [
            dict(r)
            for r in self.db.fetch_all(
                "SELECT event_uuid, event_type, endpoint_id, asset_name, severity, timestamp, summary FROM security_events ORDER BY id DESC LIMIT 300"
            )
        ]
        by_ep: dict[str, list[dict[str, Any]]] = {}
        for ev in events:
            by_ep.setdefault(ev["endpoint_id"], []).append(ev)

        candidates: list[dict[str, Any]] = []
        now = utc_now_iso()

        for ep, evs in by_ep.items():
            types = {e["event_type"] for e in evs}
            # Scenario 1: USB + network adapter change on same endpoint
            if ({"DEVICE_CONNECTED", "DEVICE_OBSERVED"} & types) and "NETWORK_ADAPTER_ADDED" in types:
                refs = [e["event_uuid"] for e in evs if e["event_type"] in ("DEVICE_CONNECTED", "NETWORK_ADAPTER_ADDED", "DEVICE_CHANGED")][:15]
                candidates.append({
                    "title": f"Correlated USB & Network Adapter Activity on {ep}",
                    "endpoint_id": ep,
                    "severity": "High",
                    "event_refs": refs,
                    "summary": "USB/device activity coincided with a new network adapter observation. Review together; not proof of compromise.",
                })
            # Scenario 2: Router config change + monitoring gap
            if "ROUTER_CONFIGURATION_CHANGED" in types and "MONITORING_GAP" in types:
                refs = [e["event_uuid"] for e in evs if e["event_type"] in ("ROUTER_CONFIGURATION_CHANGED", "MONITORING_GAP")][:15]
                candidates.append({
                    "title": f"Configuration Integrity & Visibility Gap on {ep}",
                    "endpoint_id": ep,
                    "severity": "High",
                    "event_refs": refs,
                    "summary": "Router configuration change coincided with a monitoring availability gap.",
                })
            # Scenario 3: Storage + BIOS/firmware change -> hardware maintenance review
            if "FIRMWARE_VERSION_CHANGED" in types and ({"DEVICE_REPLACED", "HARDWARE_BASELINE_CHANGED"} & types):
                refs = [e["event_uuid"] for e in evs if e["event_type"] in ("FIRMWARE_VERSION_CHANGED", "DEVICE_REPLACED", "HARDWARE_BASELINE_CHANGED")][:15]
                candidates.append({
                    "title": f"Hardware Maintenance Review on {ep}",
                    "endpoint_id": ep,
                    "severity": "Medium",
                    "event_refs": refs,
                    "summary": "Firmware and hardware baseline/replacement events occurred together. Verify maintenance tickets.",
                })

        if persist_cases:
            for c in candidates:
                exists = self.db.fetch_one("SELECT 1 FROM investigation_cases WHERE title = ?", (c["title"],))
                if exists:
                    continue
                self.db.execute(
                    """
                    INSERT INTO investigation_cases
                        (case_uuid, title, asset_name, status, severity, assigned_to, summary, evidence_refs_json, created_at, updated_at)
                    VALUES (?, ?, ?, 'Open', ?, 'local-admin', ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()), c["title"], c["endpoint_id"], c["severity"],
                        c["summary"], json.dumps(c["event_refs"]), now, now,
                    ),
                )
        return candidates
