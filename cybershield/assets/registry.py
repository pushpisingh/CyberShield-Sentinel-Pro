"""Enterprise Asset Registry with lifecycle states, ownership history, CSV I/O, and safe QR payloads."""

from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database

LIFECYCLE_STATES = (
    "Purchased",
    "In inventory",
    "Assigned",
    "In operation",
    "Under maintenance",
    "Under investigation",
    "Retired",
    "Disposed",
)

ASSET_TYPES = (
    "desktop", "laptop", "router", "switch", "access_point", "fiber_ont",
    "printer", "storage", "removable_drive", "camera", "network_appliance", "iot",
)


class AssetRegistry:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS enterprise_assets (
                asset_uuid TEXT PRIMARY KEY,
                asset_number TEXT NOT NULL UNIQUE,
                asset_type TEXT NOT NULL,
                device_name TEXT NOT NULL,
                manufacturer TEXT,
                model TEXT,
                serial_number TEXT,
                hardware_revision TEXT,
                assigned_employee TEXT,
                department TEXT,
                building TEXT,
                floor TEXT,
                room TEXT,
                location TEXT,
                purchase_date TEXT,
                warranty_expiration TEXT,
                classification TEXT DEFAULT 'internal',
                operational_state TEXT NOT NULL DEFAULT 'In inventory',
                ownership_history_json TEXT DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

    def register_asset(
        self,
        asset_number: str,
        device_name: str,
        asset_type: str = "desktop",
        *,
        manufacturer: Optional[str] = None,
        model: Optional[str] = None,
        serial_number: Optional[str] = None,
        assigned_employee: Optional[str] = None,
        department: Optional[str] = None,
        building: Optional[str] = None,
        floor: Optional[str] = None,
        room: Optional[str] = None,
        location: Optional[str] = None,
        classification: str = "internal",
        operational_state: str = "In inventory",
    ) -> str:
        if operational_state not in LIFECYCLE_STATES:
            raise ValueError(f"Invalid lifecycle state: {operational_state}")
        asset_uuid = str(uuid.uuid4())
        now = utc_now_iso()
        history = [{"owner": assigned_employee or "unassigned", "department": department or "", "changed_at": now}]
        self.db.execute(
            """
            INSERT INTO enterprise_assets (
                asset_uuid, asset_number, asset_type, device_name, manufacturer, model, serial_number,
                assigned_employee, department, building, floor, room, location, classification,
                operational_state, ownership_history_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                asset_uuid, asset_number, asset_type, device_name, manufacturer, model, serial_number,
                assigned_employee, department, building, floor, room, location, classification,
                operational_state, json.dumps(history), now, now,
            ),
        )
        return asset_uuid

    def transfer_ownership(self, asset_uuid: str, new_owner: str, new_department: str) -> None:
        row = self.db.fetch_one("SELECT ownership_history_json FROM enterprise_assets WHERE asset_uuid = ?", (asset_uuid,))
        if not row:
            raise LookupError("Asset not found")
        hist = json.loads(row["ownership_history_json"] or "[]")
        now = utc_now_iso()
        hist.append({"owner": new_owner, "department": new_department, "changed_at": now})
        self.db.execute(
            "UPDATE enterprise_assets SET assigned_employee = ?, department = ?, ownership_history_json = ?, updated_at = ? WHERE asset_uuid = ?",
            (new_owner, new_department, json.dumps(hist), now, asset_uuid),
        )

    def qr_label_payload(self, asset_uuid: str) -> str:
        """Return a non-sensitive internal QR identifier string (never includes credentials or serials)."""
        row = self.db.fetch_one("SELECT asset_number, asset_type, department FROM enterprise_assets WHERE asset_uuid = ?", (asset_uuid,))
        if not row:
            raise LookupError("Asset not found")
        return json.dumps({"cs_id": asset_uuid[:12], "tag": row["asset_number"], "type": row["asset_type"], "dept": row["department"] or ""})

    def export_csv(self, output_path: Path) -> Path:
        rows = [dict(r) for r in self.db.fetch_all("SELECT asset_uuid, asset_number, asset_type, device_name, manufacturer, model, department, location, operational_state FROM enterprise_assets ORDER BY asset_number")]
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fields = ["asset_uuid", "asset_number", "asset_type", "device_name", "manufacturer", "model", "department", "location", "operational_state"]
        with output_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for r in rows:
                w.writerow({k: ("'" + str(v) if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v) for k, v in r.items()})
        return output_path

    def import_csv(self, csv_path: Path) -> int:
        count = 0
        reader = csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8")))
        for r in reader:
            tag = (r.get("asset_number") or "").strip()
            name = (r.get("device_name") or "").strip()
            if not tag or not name:
                continue
            if self.db.fetch_one("SELECT 1 FROM enterprise_assets WHERE asset_number = ?", (tag,)):
                continue
            self.register_asset(
                tag, name, r.get("asset_type") or "desktop",
                manufacturer=r.get("manufacturer") or None,
                model=r.get("model") or None,
                department=r.get("department") or None,
                location=r.get("location") or None,
            )
            count += 1
        return count
