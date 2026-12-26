"""Role-based access control definitions and read-only permission checks."""

from __future__ import annotations

from dataclasses import dataclass

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {
        "view_dashboard",
        "view_inventory",
        "view_events",
        "view_alerts",
        "view_reports",
        "export_reports",
    },
    "analyst": {
        "view_dashboard",
        "view_inventory",
        "view_events",
        "view_alerts",
        "view_reports",
        "export_reports",
        "acknowledge_alerts",
        "manage_investigations",
        "record_inspections",
        "import_configs",
        "import_firmware_refs",
    },
    "admin": {
        "view_dashboard",
        "view_inventory",
        "view_events",
        "view_alerts",
        "view_reports",
        "export_reports",
        "acknowledge_alerts",
        "manage_investigations",
        "record_inspections",
        "import_configs",
        "import_firmware_refs",
        "approve_baselines",
        "approve_devices",
        "edit_policies",
        "manage_backups",
        "manage_endpoints",
        "view_audit",
    },
}


@dataclass(frozen=True)
class AdminContext:
    username: str = "local-admin"
    role: str = "admin"

    def can(self, permission: str) -> bool:
        return permission in ROLE_PERMISSIONS.get(self.role, set())
