"""10 reusable local security policy profiles with scope-based effective policy resolution."""

from __future__ import annotations

import json
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database

DEFAULT_PROFILES: tuple[dict[str, Any], ...] = (
    {"profile_id": "soho", "name": "Home and small office", "alert_threshold": 40, "hw_interval_min": 60, "cfg_interval_hr": 24, "retention_days": 180, "restricted_classes": ["usb_unknown"]},
    {"profile_id": "business", "name": "Standard business", "alert_threshold": 30, "hw_interval_min": 30, "cfg_interval_hr": 12, "retention_days": 365, "restricted_classes": ["usb_unknown", "usb_tethering"]},
    {"profile_id": "finance", "name": "Accounts and finance", "alert_threshold": 20, "hw_interval_min": 15, "cfg_interval_hr": 4, "retention_days": 730, "restricted_classes": ["usb_storage", "usb_keyboard", "usb_network", "usb_tethering", "usb_unknown"]},
    {"profile_id": "corporate", "name": "Corporate workstation", "alert_threshold": 30, "hw_interval_min": 30, "cfg_interval_hr": 12, "retention_days": 365, "restricted_classes": ["usb_unknown", "usb_network"]},
    {"profile_id": "server", "name": "Server environment", "alert_threshold": 15, "hw_interval_min": 10, "cfg_interval_hr": 2, "retention_days": 730, "restricted_classes": ["usb_storage", "usb_keyboard", "usb_wireless", "usb_tethering", "bluetooth_peripheral", "usb_unknown"]},
    {"profile_id": "manufacturing", "name": "Manufacturing environment", "alert_threshold": 25, "hw_interval_min": 30, "cfg_interval_hr": 6, "retention_days": 365, "restricted_classes": ["usb_storage", "usb_tethering", "usb_unknown"]},
    {"profile_id": "warehouse", "name": "Warehouse and inventory", "alert_threshold": 30, "hw_interval_min": 30, "cfg_interval_hr": 12, "retention_days": 365, "restricted_classes": ["usb_unknown", "usb_network"]},
    {"profile_id": "restricted", "name": "Restricted workstation", "alert_threshold": 10, "hw_interval_min": 5, "cfg_interval_hr": 1, "retention_days": 1095, "restricted_classes": ["usb_storage", "usb_keyboard", "usb_mouse", "usb_network", "usb_tethering", "usb_camera", "usb_microphone", "bluetooth_peripheral", "usb_unknown"]},
    {"profile_id": "offline_isolated", "name": "Offline isolated computer", "alert_threshold": 10, "hw_interval_min": 10, "cfg_interval_hr": 4, "retention_days": 1095, "restricted_classes": ["usb_network", "usb_tethering", "usb_bluetooth", "bluetooth_peripheral", "usb_storage", "usb_unknown"]},
    {"profile_id": "custom", "name": "Custom organization policy", "alert_threshold": 30, "hw_interval_min": 30, "cfg_interval_hr": 12, "retention_days": 365, "restricted_classes": []},
)


class PolicyProfileManager:
    """Manages reusable policy profiles assigned by endpoint, group, department, or organization."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_profiles (
                profile_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                settings_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_assignments (
                scope_type TEXT NOT NULL,  -- endpoint | group | department | organization
                scope_id TEXT NOT NULL,
                profile_id TEXT NOT NULL REFERENCES policy_profiles(profile_id),
                assigned_at TEXT NOT NULL,
                PRIMARY KEY (scope_type, scope_id)
            );
            """
        )
        self._seed()

    def _seed(self) -> None:
        now = utc_now_iso()
        for p in DEFAULT_PROFILES:
            self.db.execute(
                "INSERT OR IGNORE INTO policy_profiles (profile_id, name, settings_json, updated_at) VALUES (?, ?, ?, ?)",
                (p["profile_id"], p["name"], json.dumps(p), now),
            )

    def assign(self, scope_type: str, scope_id: str, profile_id: str) -> None:
        if scope_type not in ("endpoint", "group", "department", "organization"):
            raise ValueError(f"Invalid scope_type: {scope_type}")
        if not self.db.fetch_one("SELECT 1 FROM policy_profiles WHERE profile_id = ?", (profile_id,)):
            raise LookupError(f"Unknown policy profile: {profile_id}")
        self.db.execute(
            """
            INSERT INTO policy_assignments (scope_type, scope_id, profile_id, assigned_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(scope_type, scope_id) DO UPDATE SET profile_id = excluded.profile_id, assigned_at = excluded.assigned_at
            """,
            (scope_type, scope_id, profile_id, utc_now_iso()),
        )

    def resolve_effective(
        self,
        *,
        endpoint_id: Optional[str] = None,
        group_id: Optional[str] = None,
        department: Optional[str] = None,
    ) -> dict[str, Any]:
        """Resolve most-specific assigned profile: endpoint > group > department > organization > business."""
        checks = [
            ("endpoint", endpoint_id),
            ("group", group_id),
            ("department", department),
            ("organization", "default"),
        ]
        for s_type, s_id in checks:
            if not s_id:
                continue
            row = self.db.fetch_one(
                """
                SELECT p.profile_id, p.name, p.settings_json
                FROM policy_assignments a JOIN policy_profiles p ON p.profile_id = a.profile_id
                WHERE a.scope_type = ? AND a.scope_id = ?
                """,
                (s_type, s_id),
            )
            if row:
                data = json.loads(row["settings_json"])
                data["resolved_from"] = f"{s_type}:{s_id}"
                return data
        row = self.db.fetch_one("SELECT settings_json FROM policy_profiles WHERE profile_id = 'business'")
        data = json.loads(row["settings_json"]) if row else dict(DEFAULT_PROFILES[1])
        data["resolved_from"] = "default:business"
        return data

    def list_profiles(self) -> list[dict[str, Any]]:
        return [json.loads(r["settings_json"]) for r in self.db.fetch_all("SELECT settings_json FROM policy_profiles ORDER BY name")]
