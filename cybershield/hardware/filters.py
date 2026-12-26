"""USB, Bluetooth, and internal component query helpers."""

from __future__ import annotations

from typing import Any

from cybershield.database.connection import Database

USB_CLASSES = (
    "usb_storage", "usb_keyboard", "usb_mouse", "usb_hub", "usb_composite",
    "usb_network", "usb_bluetooth", "usb_camera", "usb_microphone", "usb_serial",
    "usb_printer", "usb_scanner", "usb_dock", "usb_card_reader", "usb_security_token",
    "usb_mobile", "usb_tethering", "usb_unknown",
)

BLUETOOTH_CLASSES = ("bluetooth_peripheral", "usb_bluetooth")

INTERNAL_COMPONENT_CLASSES = (
    "motherboard", "processor", "ram", "bios_uefi", "graphics",
    "storage", "storage_controller", "tpm", "secure_boot", "chassis_intrusion",
)


def list_usb_devices(db: Database, endpoint_id: str | None = None) -> list[dict[str, Any]]:
    placeholders = ",".join("?" for _ in USB_CLASSES)
    params: list[Any] = list(USB_CLASSES)
    sql = f"SELECT * FROM hardware_devices WHERE (bus_type = 'USB' OR hardware_class IN ({placeholders}))"
    if endpoint_id:
        sql += " AND endpoint_id = ?"
        params.append(endpoint_id)
    sql += " ORDER BY last_observed DESC"
    return [dict(r) for r in db.fetch_all(sql, params)]


def list_bluetooth_devices(db: Database, endpoint_id: str | None = None) -> list[dict[str, Any]]:
    placeholders = ",".join("?" for _ in BLUETOOTH_CLASSES)
    params: list[Any] = list(BLUETOOTH_CLASSES)
    sql = f"SELECT * FROM hardware_devices WHERE (bus_type = 'Bluetooth' OR hardware_class IN ({placeholders}))"
    if endpoint_id:
        sql += " AND endpoint_id = ?"
        params.append(endpoint_id)
    sql += " ORDER BY last_observed DESC"
    return [dict(r) for r in db.fetch_all(sql, params)]


def list_internal_components(db: Database, endpoint_id: str | None = None) -> list[dict[str, Any]]:
    placeholders = ",".join("?" for _ in INTERNAL_COMPONENT_CLASSES)
    params: list[Any] = list(INTERNAL_COMPONENT_CLASSES)
    sql = f"SELECT * FROM hardware_devices WHERE hardware_class IN ({placeholders})"
    if endpoint_id:
        sql += " AND endpoint_id = ?"
        params.append(endpoint_id)
    sql += " ORDER BY hardware_class, name"
    return [dict(r) for r in db.fetch_all(sql, params)]
