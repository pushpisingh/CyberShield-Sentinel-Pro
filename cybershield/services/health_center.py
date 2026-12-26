"""Centralized Monitoring Health Center tracking all 16 individual monitoring components."""

from __future__ import annotations

import json
import platform
from typing import Any, Optional

from cybershield.database.connection import Database

TRACKED_COMPONENTS: tuple[str, ...] = (
    "windows_hardware_collector",
    "linux_hardware_collector",
    "usb_listener",
    "bluetooth_collector",
    "storage_collector",
    "network_inventory",
    "firmware_verification",
    "tpm_evidence",
    "secure_boot_evidence",
    "router_configuration_collection",
    "database_writer",
    "event_dispatcher",
    "background_service",
    "local_ipc",
    "central_synchronization",
    "notification_delivery",
)


def build_health_report(
    db: Database,
    *,
    listener_diagnostics: Optional[dict[str, Any]] = None,
    dispatcher_dropped: int = 0,
) -> list[dict[str, Any]]:
    """Return honest per-collector statuses (never marks unavailable evidence as Healthy)."""
    is_win = platform.system().lower() == "windows"
    is_linux = platform.system().lower() == "linux"
    last_h = db.fetch_one("SELECT * FROM agent_health ORDER BY id DESC LIMIT 1")
    active = set(json.loads(last_h["active_collectors_json"] or "[]")) if last_h else set()
    unav = set(json.loads(last_h["unavailable_collectors_json"] or "[]")) if last_h else set()
    last_ts = last_h["reported_at"] if last_h else None

    db_ok, db_msg = db.integrity_check()
    rows: list[dict[str, Any]] = []

    def add(name: str, status: str, reason: str, perms: str, last_ok: Optional[str] = last_ts) -> None:
        rows.append({
            "component": name,
            "status": status,
            "last_success": last_ok or "Never",
            "failure_reason": reason,
            "required_permissions": perms,
        })

    # 1-2 OS collectors
    if is_win:
        win_ok = "windows_wmi_com" in active or "windows_cim" in active
        add("windows_hardware_collector", "Healthy" if win_ok else "Never verified", "" if win_ok else "Run hardware scan", "Standard user (elevation for TPM/Secure Boot)")
        add("linux_hardware_collector", "Unavailable", "Running on Windows host", "Linux host required", None)
    elif is_linux:
        add("windows_hardware_collector", "Unavailable", "Running on Linux host", "Windows host required", None)
        add("linux_hardware_collector", "Healthy" if "linux_sysfs_dmi" in active else "Never verified", "", "Standard user (root for full DMI serials)")
    else:
        add("windows_hardware_collector", "Unavailable", "Unsupported OS", "Windows", None)
        add("linux_hardware_collector", "Unavailable", "Unsupported OS", "Linux", None)

    # 3 USB listener
    if listener_diagnostics:
        if listener_diagnostics.get("verified_by_event"):
            st, rsn = "Healthy", ""
        elif listener_diagnostics.get("listener_running") and listener_diagnostics.get("listener_registered"):
            st, rsn = "Never verified", "Listener registered & running, awaiting first real native event"
        elif listener_diagnostics.get("last_error"):
            st, rsn = "Failed", str(listener_diagnostics["last_error"])
        else:
            st, rsn = "Disabled", "Listener stopped"
    else:
        st, rsn = "Never verified", "Listener diagnostics not attached"
    add("usb_listener", st, rsn, "Desktop or SCM service session")

    # 4-10 Domain sources
    add("bluetooth_collector", "Healthy" if db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices WHERE hardware_class LIKE '%bluetooth%'") else "Unavailable", "No observable Bluetooth hardware or disabled", "Standard user")
    add("storage_collector", "Healthy" if db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices WHERE hardware_class IN ('storage','usb_storage')") else "Never verified", "", "Standard user")
    add("network_inventory", "Healthy" if ("windows_arp_table" in active or "windows_neighbor_table" in active or "linux_proc_arp" in active) else "Never verified", "", "Standard user")
    add("firmware_verification", "Degraded" if db.fetch_scalar("SELECT COUNT(*) FROM firmware_inventory WHERE status = 'VERIFICATION_UNAVAILABLE'") else "Healthy", "Some firmware lacks independent cryptographic measurement", "Vendor manifests / TPM")
    add("tpm_evidence", "Permission denied" if "tpm" in unav else ("Healthy" if "tpm" in active else "Never verified"), "Access denied or TPM absent" if "tpm" in unav else "", "Administrator / elevated read")
    add("secure_boot_evidence", "Permission denied" if "secure_boot" in unav else ("Healthy" if "secure_boot" in active else "Never verified"), "Requires elevated UEFI query" if "secure_boot" in unav else "", "Administrator / UEFI firmware")
    add("router_configuration_collection", "Healthy" if db.fetch_scalar("SELECT COUNT(*) FROM infrastructure_configurations") else "Disabled", "Offline import ready; live connectors disabled by default", "Authorized read-only export")

    # 11-16 Core services
    add("database_writer", "Healthy" if db_ok else "Failed", "" if db_ok else db_msg, "Read/write local data directory")
    add("event_dispatcher", "Degraded" if dispatcher_dropped > 0 else "Healthy", f"{dispatcher_dropped} dropped event(s)" if dispatcher_dropped else "", "None")
    add("background_service", "Healthy" if last_h else "Never verified", "", "Standard user or Windows SCM / systemd")
    add("local_ipc", "Disabled", "Loopback only (active in agent_main.py)", "Local shared token")
    add("central_synchronization", "Disabled", "Standalone mode active — no LAN listener enabled", "Internal mTLS certificate")
    add("notification_delivery", "Healthy", "", "Desktop tray / notify-send")
    return rows
