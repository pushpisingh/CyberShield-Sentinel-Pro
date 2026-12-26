"""Authoritative hardware event-origin classification and category normalization."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class EventOrigin(str, Enum):
    WINDOWS_NATIVE = "windows_native"
    LINUX_NATIVE = "linux_native"
    RECONCILIATION = "reconciliation"
    INITIAL_INVENTORY = "initial_inventory"
    SYNTHETIC = "synthetic"
    IMPORTED = "imported"
    UNKNOWN = "unknown"


_SOURCE_TO_ORIGIN: dict[str, EventOrigin] = {
    "windows_wm_devicechange": EventOrigin.WINDOWS_NATIVE,
    "windows_cfgmgr32": EventOrigin.WINDOWS_NATIVE,
    "windows_native": EventOrigin.WINDOWS_NATIVE,
    "linux_pyudev": EventOrigin.LINUX_NATIVE,
    "linux_native": EventOrigin.LINUX_NATIVE,
    "reconciler": EventOrigin.RECONCILIATION,
    "reconciliation": EventOrigin.RECONCILIATION,
    "initial_inventory": EventOrigin.INITIAL_INVENTORY,
    "synthetic": EventOrigin.SYNTHETIC,
    "synth": EventOrigin.SYNTHETIC,
    "test": EventOrigin.SYNTHETIC,
    "imported": EventOrigin.IMPORTED,
}

PHYSICAL_NATIVE_ORIGINS: frozenset[EventOrigin] = frozenset({
    EventOrigin.WINDOWS_NATIVE,
    EventOrigin.LINUX_NATIVE,
})


def classify_event_origin(source: Optional[str], explicit_origin: Optional[str] = None) -> EventOrigin:
    """Resolve canonical EventOrigin. Unknown/missing origins NEVER default to physical."""
    if explicit_origin:
        raw_o = explicit_origin.strip().lower()
        try:
            return EventOrigin(raw_o)
        except ValueError:
            pass
    norm = (source or "").strip().lower()
    if norm in _SOURCE_TO_ORIGIN:
        return _SOURCE_TO_ORIGIN[norm]
    return EventOrigin.UNKNOWN


def is_physical_native_origin(source: Optional[str], explicit_origin: Optional[str] = None) -> bool:
    """Return True ONLY for genuine Windows or Linux native OS collector origins."""
    return classify_event_origin(source, explicit_origin) in PHYSICAL_NATIVE_ORIGINS


def parse_utc_epoch(ts: Optional[str]) -> Optional[float]:
    """Parse an ISO-8601 timestamp reliably into UTC epoch seconds (handles differing fractional precision & Z/+00:00)."""
    if not ts:
        return None
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def compare_utc_timestamps(candidate: Optional[str], current: Optional[str]) -> Optional[int]:
    """Compare two timestamps in UTC epoch space.

    Returns:
      -1 if candidate is strictly older than current (or candidate is malformed while current is valid),
       0 if equal,
      +1 if candidate is strictly newer than current (or current is malformed while candidate is valid),
      None if both are missing/malformed.
    """
    cand_e = parse_utc_epoch(candidate)
    cur_e = parse_utc_epoch(current)
    if cand_e is None and cur_e is None:
        return None
    if cand_e is None:
        # Malformed/missing incoming timestamp must NEVER overwrite a valid committed timestamp.
        return -1
    if cur_e is None:
        return 1
    if cand_e < cur_e:
        return -1
    if cand_e > cur_e:
        return 1
    return 0


def is_older_timestamp(candidate: Optional[str], current: Optional[str]) -> bool:
    """Return True if candidate must NOT overwrite current due to being older or malformed."""
    cmp_val = compare_utc_timestamps(candidate, current)
    return cmp_val is not None and cmp_val < 0


def resolve_acceptance_category(notif: Any, cached_class: Optional[str] = None) -> Optional[str]:
    """Independently infer observed acceptance category from collector metadata (never substitutes selected category).

    F24: Partitions, child USB interfaces, and non-USB block devices (NVMe/SATA/loop/virtio/unknown bus)
    NEVER qualify as 'USB flash drive'.
    """
    details = getattr(notif, "details", None) or {}
    subsys = str(details.get("subsystem") or "").strip().lower()
    devtype = str(details.get("devtype") or details.get("device_type") or "").strip().lower()
    enum = str(details.get("enumerator") or "").strip().lower()
    id_bus = str(details.get("id_bus") or details.get("storage_bus") or "").strip().lower()
    id_type = str(details.get("id_type") or "").strip().lower()
    iface_guid = str(details.get("interface_guid") or "").strip().upper()
    parent_subsys = str(details.get("parent_subsystem") or "").strip().lower()
    parent_path = str(details.get("parent_sys_path") or "").strip().lower()
    bus = str(getattr(notif, "bus_type", None) or "").strip().lower()
    inst = str(getattr(notif, "instance_id", None) or "").strip().lower()
    name = str(getattr(notif, "device_name", None) or "").strip().lower()
    prod = str(details.get("product") or "").strip().lower()
    label = f"{name} {prod}".strip()
    cls = str(cached_class or "").strip().lower()

    # Partitions and child interfaces must never count as additional physical plug events
    if devtype in ("partition", "usb_interface"):
        return None

    # F30: Explicit optical-drive evidence takes priority over generic USB block storage classification
    is_optical = (
        bool(details.get("is_optical"))
        or id_type == "cd"
        or devtype == "cdrom"
        or "usbstor#cdrom" in inst
        or str(details.get("id_cdrom") or "").strip() == "1"
        or str(details.get("id_cdrom_dvd") or "").strip() == "1"
        or str(details.get("id_cdrom_bd") or "").strip() == "1"
        or str(details.get("id_drive_optical") or "").strip() == "1"
        or cls in ("optical_drive", "cdrom", "dvd_drive")
        or inst.endswith("/sr0")
        or "/sr" in inst
        or "cdrom" in label
        or "dvd" in label
        or "optical" in label
    )
    if is_optical:
        return None

    if subsys in ("video4linux", "media") or cls in ("webcam", "usb_camera", "camera") or "video" in inst or "camera" in label or "webcam" in label:
        return "Webcam"
    if subsys == "bluetooth" or cls in ("bluetooth_peripheral", "usb_bluetooth") or "bluetooth" in bus:
        return "USB Bluetooth adapter"
    if subsys == "net" or cls in ("usb_network", "network_controller"):
        return "USB Wi-Fi adapter" if ("wifi" in label or "wlan" in label or "wireless" in label) else "USB Ethernet adapter"
    if cls == "usb_keyboard" or "keyboard" in label:
        return "USB keyboard"
    if cls == "usb_mouse" or "mouse" in label:
        return "USB mouse"
    if cls == "usb_hub" or "hub" in label:
        return "USB hub"

    # Card reader evidence (SD/MMC flash media flags or explicit name/class)
    has_card_flag = str(details.get("id_drive_flash_sd") or details.get("id_drive_media_flash") or "").strip() == "1"
    if cls == "usb_card_reader" or "card reader" in label or has_card_flag:
        return "Memory card reader"

    # RC11: Windows USBSTOR Disk interface paths (`\\?\USBSTOR#Disk&Ven_...#SERIAL&0#{53F56307-...}`)
    is_win_usbstor_disk = (
        (enum == "usbstor" or "usbstor#" in inst)
        and (devtype == "disk" or "usbstor#disk" in inst or iface_guid == "{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}")
    )
    if is_win_usbstor_disk:
        if "ssd" in label and ("external" in label or "portable" in label or "t7" in label or "t5" in label):
            return "External SSD"
        if "hdd" in label or "my passport" in label or "elements" in label:
            return "External HDD"
        return "USB flash drive"

    # Explicit non-USB block transports (NVMe, SATA/ATA, loop, virtio, unknown) NEVER count as USB flash drive!
    has_usb_transport = (
        id_bus == "usb"
        or bus == "usb"
        or enum in ("usb", "usbstor")
        or cls == "usb_storage"
        or parent_subsys == "usb"
        or "/usb" in parent_path
        or "usb#" in inst
        or "usbstor#" in inst
        or "/usb" in inst
    )
    is_non_usb_block = (
        id_bus in ("nvme", "ata", "sata", "virtio", "scsi", "mmc")
        or bus in ("nvme", "ata", "sata", "virtio", "scsi", "mmc")
        or "virtual/block/loop" in inst
        or "/loop" in inst
        or "nvme" in inst
    )
    if subsys == "block":
        if not has_usb_transport or (is_non_usb_block and id_bus != "usb" and bus != "usb"):
            return None
        return "USB flash drive"

    if cls == "usb_storage":
        return "USB flash drive"
    if has_usb_transport and not is_non_usb_block and ("flash" in label or "storage" in label or "disk" in label):
        return "USB flash drive"
    # Bare Windows USB device interface path without USBSTOR or cached class stays unresolved (enters CLASSIFICATION_PENDING in agent!)
    return None
