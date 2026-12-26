"""Authoritative canonical hardware identity fingerprinting, resolution, and confidence scoring."""

from __future__ import annotations

import uuid
from typing import Any, Optional

from cybershield.models.schemas import DeviceRecord
from cybershield.security.crypto import compute_sha256

_NAMESPACE = uuid.UUID("a3f0c812-4b5d-4e92-8d19-6c7a1f3e0b22")


def normalize_instance_id(instance_id: Optional[str]) -> str:
    return (instance_id or "").strip().upper()


def canonical_device_path_stem(instance_id: Optional[str]) -> str:
    """Normalize `\\?\\USBSTOR#...#{GUID}` and `USBSTOR\\...` to a comparable stem without losing raw paths."""
    s = normalize_instance_id(instance_id)
    if not s:
        return ""
    if s.startswith("\\\\?\\"):
        s = s[4:]
    s = s.replace("#", "\\").replace("/", "\\")
    # Strip trailing interface GUID segment `\{...}`
    if s.endswith("}") and "\\{" in s:
        s = s.rsplit("\\{", 1)[0]
    while "\\\\" in s:
        s = s.replace("\\\\", "\\")
    return s.strip("\\")


def is_reliable_usb_serial(serial: Optional[str]) -> bool:
    """Return True only for genuine device serial tokens (never port-path IDs like `6&1D7E6C28&0&3`)."""
    s = (serial or "").strip().upper()
    if len(s) < 4 or s in ("0000", "NONE", "UNKNOWN", "NULL", "KBD", "MOU"):
        return False
    # Windows generates `&`-delimited instance prefixes when a device has no hardware serial
    if "&" in s:
        return False
    return True


def compute_device_fingerprint(device: DeviceRecord) -> str:
    """Compute a stable hash fingerprint without fabricating missing serial numbers.

    Prefers serial+VID/PID/class; falls back to instance_id+port+class so two
    identical serial-less USB devices plugged into distinct ports stay distinct.
    """
    parts = [
        device.endpoint_id,
        device.hardware_class,
        (device.vendor_id or "").upper(),
        (device.product_id or "").upper(),
        (device.serial_number or "").strip().upper(),
        (device.mac_address or "").strip().upper(),
        # Include instance_id/port whenever serial is absent so identical devices stay distinct
        "" if device.serial_number else (normalize_instance_id(device.instance_id) or device.port_info or device.name),
    ]
    return compute_sha256("|".join(parts))


def stable_device_uuid(device: DeviceRecord) -> str:
    """Deterministic UUID5 derived from the hardware fingerprint."""
    return str(uuid.uuid5(_NAMESPACE, compute_device_fingerprint(device)))


def resolve_canonical_device_uuid(
    db: Any,
    endpoint_id: str,
    *,
    instance_id: Optional[str] = None,
    serial_number: Optional[str] = None,
    vendor_id: Optional[str] = None,
    product_id: Optional[str] = None,
    mac_address: Optional[str] = None,
    hardware_class: str = "unknown",
    port_info: Optional[str] = None,
    name: str = "",
) -> tuple[str, bool]:
    """Resolve one authoritative canonical `device_uuid` shared by native events AND inventory scans.

    Returns `(device_uuid, matched_existing)`.
    Never merges distinct serial-less devices solely on matching VID:PID.
    """
    norm_inst = normalize_instance_id(instance_id)
    norm_serial = (serial_number or "").strip().upper()
    norm_vid = (vendor_id or "").strip().upper()
    norm_pid = (product_id or "").strip().upper()
    norm_mac = (mac_address or "").strip().upper()

    # 1. Exact OS device instance path match (matches preliminary native record -> enriched inventory!)
    if norm_inst:
        row = db.fetch_one(
            "SELECT device_uuid FROM hardware_devices WHERE endpoint_id = ? AND UPPER(instance_id) = ? LIMIT 1",
            (endpoint_id, norm_inst),
        )
        if row:
            return str(row["device_uuid"]), True
        # 1b. Stem-normalized match (`\\?\USB#...#{GUID}` <-> `USB\...`) so native events don't duplicate WMI rows
        target_stem = canonical_device_path_stem(norm_inst)
        if target_stem:
            cands = db.fetch_all(
                "SELECT device_uuid, instance_id FROM hardware_devices WHERE endpoint_id = ? AND instance_id IS NOT NULL",
                (endpoint_id,),
            )
            for cr in cands:
                if canonical_device_path_stem(cr["instance_id"]) == target_stem:
                    return str(cr["device_uuid"]), True

    # 2. Reliable serial number + VID/PID match (only when serial is genuinely present)
    if norm_serial and norm_vid and norm_pid:
        row = db.fetch_one(
            """
            SELECT device_uuid FROM hardware_devices
            WHERE endpoint_id = ? AND UPPER(serial_number) = ? AND UPPER(vendor_id) = ? AND UPPER(product_id) = ?
            LIMIT 1
            """,
            (endpoint_id, norm_serial, norm_vid, norm_pid),
        )
        if row:
            return str(row["device_uuid"]), True

    # 3. Network interface MAC match (when present)
    if norm_mac:
        row = db.fetch_one(
            "SELECT device_uuid FROM hardware_devices WHERE endpoint_id = ? AND UPPER(mac_address) = ? LIMIT 1",
            (endpoint_id, norm_mac),
        )
        if row:
            return str(row["device_uuid"]), True

    # 4. Deterministic new canonical UUID5 matching `compute_device_fingerprint` formula
    key_parts = [
        endpoint_id,
        hardware_class,
        norm_vid,
        norm_pid,
        norm_serial,
        norm_mac,
        "" if norm_serial else (norm_inst or port_info or name),
    ]
    return str(uuid.uuid5(_NAMESPACE, compute_sha256("|".join(key_parts)))), False


def compute_identity_confidence(device: DeviceRecord) -> float:
    """Score identity confidence from 0.0 to 1.0 based solely on observable identifiers."""
    score = 0.1
    if device.serial_number:
        score += 0.45
    if device.vendor_id and device.product_id:
        score += 0.2
    if device.mac_address:
        score += 0.25
    if device.instance_id:
        score += 0.1
    if device.manufacturer:
        score += 0.05
    if device.model:
        score += 0.05
    return round(min(1.0, score), 2)
