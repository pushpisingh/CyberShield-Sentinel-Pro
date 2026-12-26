"""Thread-safe device metadata cache preserving identity across removal and rapid reconnect."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.hardware.identity import canonical_device_path_stem, is_reliable_usb_serial
from cybershield.models.schemas import DeviceRecord


@dataclass
class CachedDevice:
    device_uuid: str
    instance_id: Optional[str]
    name: str
    hardware_class: str
    manufacturer: Optional[str] = None
    serial_number: Optional[str] = None
    vendor_id: Optional[str] = None
    product_id: Optional[str] = None
    bus_type: Optional[str] = None
    port_info: Optional[str] = None
    parent_device: Optional[str] = None
    child_interfaces: list[str] = field(default_factory=list)
    approval_status: str = "unreviewed"
    risk_score: int = 0
    connected: bool = True
    last_seen: str = field(default_factory=utc_now_iso)
    raw_metadata: dict[str, Any] = field(default_factory=dict)


class DeviceCache:
    """In-memory metadata cache so removal events retain complete device context."""

    def __init__(self, max_removed_history: int = 512) -> None:
        self._lock = threading.RLock()
        self._by_uuid: dict[str, CachedDevice] = {}
        self._by_instance: dict[str, str] = {}
        self._by_stem: dict[str, str] = {}
        self._by_serial: dict[str, str] = {}
        self._recent_removals: deque[CachedDevice] = deque(maxlen=max_removed_history)

    def put(self, dev: DeviceRecord | CachedDevice) -> CachedDevice:
        with self._lock:
            if isinstance(dev, CachedDevice):
                entry = dev
            else:
                entry = CachedDevice(
                    device_uuid=dev.device_uuid,
                    instance_id=dev.instance_id,
                    name=dev.name,
                    hardware_class=dev.hardware_class,
                    manufacturer=dev.manufacturer,
                    serial_number=dev.serial_number,
                    vendor_id=dev.vendor_id,
                    product_id=dev.product_id,
                    bus_type=dev.bus_type,
                    port_info=dev.port_info,
                    parent_device=dev.parent_device,
                    child_interfaces=list(dev.child_interfaces),
                    approval_status=dev.approval_status,
                    risk_score=dev.risk_score,
                    connected=dev.connected,
                    last_seen=dev.last_observed or utc_now_iso(),
                    raw_metadata=dict(dev.metadata),
                )
            self._by_uuid[entry.device_uuid] = entry
            if entry.instance_id:
                self._by_instance[entry.instance_id.upper()] = entry.device_uuid
                stem = canonical_device_path_stem(entry.instance_id)
                if stem:
                    self._by_stem[stem] = entry.device_uuid
            ser = (entry.serial_number or "").strip().upper()
            if "&" in ser and entry.instance_id and "USBSTOR" in entry.instance_id.upper():
                ser = ser.rsplit("&", 1)[0].strip()
            if is_reliable_usb_serial(ser):
                self._by_serial[ser] = entry.device_uuid
            return entry

    def get_by_uuid(self, device_uuid: str) -> Optional[CachedDevice]:
        with self._lock:
            return self._by_uuid.get(device_uuid)

    def get_by_instance(self, instance_id: str) -> Optional[CachedDevice]:
        with self._lock:
            uid = self._by_instance.get(instance_id.upper())
            if not uid:
                stem = canonical_device_path_stem(instance_id)
                if stem:
                    uid = self._by_stem.get(stem)
            return self._by_uuid.get(uid) if uid else None

    def get_by_serial(self, serial_hint: str) -> Optional[CachedDevice]:
        """Correlate USB parent and USBSTOR child interfaces sharing a reliable serial number."""
        norm = (serial_hint or "").strip().upper()
        if "&" in norm:
            norm = norm.rsplit("&", 1)[0].strip()
        if not is_reliable_usb_serial(norm):
            return None
        with self._lock:
            uid = self._by_serial.get(norm)
            return self._by_uuid.get(uid) if uid else None

    def mark_removed(self, key: str) -> Optional[CachedDevice]:
        """Mark device disconnected by UUID or instance_id while preserving metadata."""
        with self._lock:
            entry = self._by_uuid.get(key)
            if entry is None:
                uid = self._by_instance.get(key.upper())
                entry = self._by_uuid.get(uid) if uid else None
            if entry is None:
                return None
            entry.connected = False
            entry.last_seen = utc_now_iso()
            self._recent_removals.append(entry)
            return entry

    def find_composite_children(self, parent_instance_id: str) -> list[CachedDevice]:
        parent_norm = parent_instance_id.upper()
        with self._lock:
            return [
                d for d in self._by_uuid.values()
                if d.parent_device and d.parent_device.upper() == parent_norm
            ]

    def active_devices(self) -> list[CachedDevice]:
        with self._lock:
            return [d for d in self._by_uuid.values() if d.connected]

    def recent_removals(self, limit: int = 50) -> list[CachedDevice]:
        with self._lock:
            return list(self._recent_removals)[-limit:]

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_uuid)
