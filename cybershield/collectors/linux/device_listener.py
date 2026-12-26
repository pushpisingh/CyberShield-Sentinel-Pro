"""Linux native real-time hardware event listener powered by pyudev (add/remove/change/bind/unbind)."""

from __future__ import annotations

import logging
import platform
import threading
from typing import Any, Callable, Optional

from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import EventOrigin

logger = logging.getLogger("cybershield.linux_listener")

SUPPORTED_ACTIONS = {"add": "arrival", "remove": "removal", "change": "change", "bind": "bind", "unbind": "unbind"}


def translate_udev_event(action: str, device: Any) -> Optional[RawDeviceNotification]:
    """Pure translator converting a pyudev Device event to RawDeviceNotification (unit-testable everywhere)."""
    mapped = SUPPORTED_ACTIONS.get((action or "").lower())
    if not mapped:
        return None
    props = getattr(device, "properties", None) or {}
    subsys = getattr(device, "subsystem", None)
    sys_path = getattr(device, "sys_path", None)
    dev_type = props.get("DEVTYPE") or getattr(device, "device_type", None)
    id_bus = str(props.get("ID_BUS") or "").strip().lower() or None
    parent = getattr(device, "parent", None)
    parent_sys_path = str(getattr(parent, "sys_path", "")) or None if parent is not None else None
    parent_subsys = str(getattr(parent, "subsystem", "")) or None if parent is not None else None
    model = None
    if hasattr(device, "get"):
        model = device.get("ID_MODEL") or device.get("ID_MODEL_FROM_DATABASE") or device.get("PRODUCT")
    if not model:
        model = props.get("ID_MODEL") or props.get("ID_MODEL_FROM_DATABASE") or props.get("PRODUCT")

    if subsys == "usb":
        bus = "USB"
    elif subsys == "pci":
        bus = "PCIe"
    elif subsys == "bluetooth":
        bus = "Bluetooth"
    elif subsys == "block":
        # Preserve actual block transport from ID_BUS (never assume USB for NVMe/SATA/loop/unknown!)
        if id_bus == "usb":
            bus = "USB"
        elif id_bus == "nvme":
            bus = "NVMe"
        elif id_bus in ("ata", "sata"):
            bus = "SATA"
        elif id_bus == "scsi":
            bus = "SCSI"
        elif id_bus == "mmc":
            bus = "MMC"
        elif id_bus:
            bus = id_bus.upper()
        else:
            bus = None
    else:
        bus = subsys

    return RawDeviceNotification(
        action=mapped,
        instance_id=str(sys_path) if sys_path else None,
        device_name=str(model) if model else None,
        bus_type=str(bus) if bus else None,
        source="linux_pyudev",
        origin=EventOrigin.LINUX_NATIVE.value,
        details={
            "subsystem": subsys,
            "udev_action": action,
            "devtype": dev_type,
            "id_bus": id_bus,
            "id_type": props.get("ID_TYPE"),
            "id_cdrom": props.get("ID_CDROM"),
            "id_cdrom_dvd": props.get("ID_CDROM_DVD"),
            "id_cdrom_bd": props.get("ID_CDROM_BD"),
            "id_cdrom_media": props.get("ID_CDROM_MEDIA"),
            "id_drive_optical": props.get("ID_DRIVE_OPTICAL"),
            "id_drive_flash_sd": props.get("ID_DRIVE_FLASH_SD"),
            "id_drive_media_flash": props.get("ID_DRIVE_MEDIA_FLASH"),
            "vid": props.get("ID_VENDOR_ID"),
            "pid": props.get("ID_MODEL_ID"),
            "serial": props.get("ID_SERIAL_SHORT"),
            "parent_sys_path": parent_sys_path,
            "parent_subsystem": parent_subsys,
        },
    )


class LinuxDeviceListener:
    """Background pyudev monitor handling add, remove, change, bind, and unbind events."""

    def __init__(self, callback: Callable[[RawDeviceNotification], None], subsystems: tuple[str, ...] = ("usb", "block", "net", "bluetooth", "input")) -> None:
        self._callback = callback
        self._subsystems = subsystems
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.available = platform.system().lower() == "linux"
        self.status = "stopped"
        self.last_error: Optional[str] = None

    def start(self) -> bool:
        if not self.available:
            self.status = "unavailable_platform"
            self.last_error = "LinuxDeviceListener is only available on Linux."
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="linux-pyudev-listener")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3.0)
            self._thread = None
        self.status = "stopped"

    def _run_loop(self) -> None:
        try:
            import pyudev  # type: ignore
        except ImportError as exc:
            self.status = "unavailable_dependency"
            self.last_error = f"pyudev not installed: {exc}"
            return
        try:
            context = pyudev.Context()
            monitor = pyudev.Monitor.from_netlink(context)
            for sub in self._subsystems:
                try:
                    monitor.filter_by(subsystem=sub)
                except Exception:
                    pass
            monitor.start()
            self.status = "running"
            while not self._stop_event.is_set():
                device = monitor.poll(timeout=0.5)
                if device is None:
                    continue
                notif = translate_udev_event(getattr(device, "action", ""), device)
                if notif:
                    self._callback(notif)
        except Exception as exc:
            self.status = "failed"
            self.last_error = str(exc)
            logger.exception("LinuxDeviceListener failed: %s", exc)
            self._callback(RawDeviceNotification(action="collector_error", source="linux_pyudev", details={"error": str(exc)}))
