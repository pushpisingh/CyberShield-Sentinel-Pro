"""Windows native real-time device listener using a hidden top-level window + RegisterDeviceNotificationW."""

from __future__ import annotations

import ctypes
import logging
import platform
import re
import threading
import uuid
from ctypes import wintypes
from typing import Any, Callable, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import EventOrigin

logger = logging.getLogger("cybershield.win_listener")

WM_DEVICECHANGE = 0x0219
WM_POWERBROADCAST = 0x0218
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010

DBT_DEVICEARRIVAL = 0x8000
DBT_DEVICEREMOVECOMPLETE = 0x8004
DBT_DEVNODES_CHANGED = 0x0007
DBT_DEVTYP_VOLUME = 0x00000002
DBT_DEVTYP_DEVICEINTERFACE = 0x00000005
DEVICE_NOTIFY_WINDOW_HANDLE = 0x00000000

PBT_APMSUSPEND = 0x0004
PBT_APMRESUMEAUTOMATIC = 0x0012
PBT_APMRESUMESUSPEND = 0x0007

# Explicit Windows device interface GUIDs registered via RegisterDeviceNotificationW
DEVICE_INTERFACE_GUIDS: dict[str, str] = {
    "usb": "{A5DCBF10-6530-11D2-901F-00C04FB951ED}",
    "disk": "{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}",
    "hid": "{4D1E55B2-F16F-11CF-88CB-001111000030}",
    "network": "{CAC88484-7515-4C03-82E6-71A87ABAC361}",
}


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _DEV_BROADCAST_HDR(ctypes.Structure):
    _fields_ = [
        ("dbch_size", wintypes.DWORD),
        ("dbch_devicetype", wintypes.DWORD),
        ("dbch_reserved", wintypes.DWORD),
    ]


class _DEV_BROADCAST_VOLUME(ctypes.Structure):
    _fields_ = [
        ("dbcv_size", wintypes.DWORD),
        ("dbcv_devicetype", wintypes.DWORD),
        ("dbcv_reserved", wintypes.DWORD),
        ("dbcv_unitmask", wintypes.DWORD),
        ("dbcv_flags", wintypes.WORD),
    ]


class _DEV_BROADCAST_DEVICEINTERFACE_W(ctypes.Structure):
    _fields_ = [
        ("dbcc_size", wintypes.DWORD),
        ("dbcc_devicetype", wintypes.DWORD),
        ("dbcc_reserved", wintypes.DWORD),
        ("dbcc_classguid", _GUID),
        ("dbcc_name", wintypes.WCHAR * 1),
    ]


def _uuid_to_win_guid(guid_str: str) -> _GUID:
    u = uuid.UUID(guid_str)
    b = u.bytes_le
    data1 = int.from_bytes(b[0:4], "little")
    data2 = int.from_bytes(b[4:6], "little")
    data3 = int.from_bytes(b[6:8], "little")
    data4 = (ctypes.c_ubyte * 8).from_buffer_copy(b[8:16])
    return _GUID(data1, data2, data3, data4)


_WIN_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", re.IGNORECASE)
_WIN_GUID_RE = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
_WIN_VEN_RE = re.compile(r"Ven_([^&#\\]+)", re.IGNORECASE)
_WIN_PROD_RE = re.compile(r"Prod_([^&#\\]+)", re.IGNORECASE)
_WIN_REV_RE = re.compile(r"Rev_([^&#\\]+)", re.IGNORECASE)
_WIN_USBSTOR_TYPE_RE = re.compile(r"USBSTOR#(Disk|CdRom|Floppy|Sequential|Enclosure)", re.IGNORECASE)


def _format_win_guid(g: _GUID) -> str:
    b = bytes(g.Data4)
    return (
        f"{{{g.Data1:08X}-{g.Data2:04X}-{g.Data3:04X}-"
        f"{b[0]:02X}{b[1]:02X}-{b[2]:02X}{b[3]:02X}{b[4]:02X}{b[5]:02X}{b[6]:02X}{b[7]:02X}}}"
    )


def parse_windows_device_interface(dev_name: Optional[str], class_guid: Optional[str] = None) -> dict[str, Any]:
    """Parse rich read-only metadata from a complete Windows device interface path (never truncates)."""
    raw = str(dev_name or "")
    info: dict[str, Any] = {
        "raw_path_length": len(raw),
        "enumerator": None,
        "interface_guid": class_guid.upper() if class_guid else None,
        "vid": None,
        "pid": None,
        "device_type": None,
        "vendor": None,
        "product": None,
        "revision": None,
        "serial_hint": None,
        "parent_serial_hint": None,
        "storage_bus": None,
        "is_optical": False,
    }
    if not raw:
        return info

    if not info["interface_guid"]:
        gm = _WIN_GUID_RE.search(raw)
        if gm:
            info["interface_guid"] = gm.group(0).upper()

    # Strip \\?\ prefix cleanly for enumerator inspection while keeping original path intact in instance_id
    stripped = raw[4:] if raw.startswith("\\\\?\\") else raw
    parts = [p for p in stripped.replace("\\", "#").split("#") if p]
    if parts:
        info["enumerator"] = parts[0].upper()

    vm = _WIN_VID_PID_RE.search(raw)
    if vm:
        info["vid"] = vm.group(1).upper()
        info["pid"] = vm.group(2).upper()

    if info["enumerator"] == "USBSTOR":
        info["storage_bus"] = "USB"
        tm = _WIN_USBSTOR_TYPE_RE.search(raw)
        if tm:
            info["device_type"] = tm.group(1).lower()
            if info["device_type"] == "cdrom":
                info["is_optical"] = True
        ven_m = _WIN_VEN_RE.search(raw)
        prod_m = _WIN_PROD_RE.search(raw)
        rev_m = _WIN_REV_RE.search(raw)
        if ven_m:
            info["vendor"] = ven_m.group(1).replace("_", " ").strip()
        if prod_m:
            info["product"] = prod_m.group(1).replace("_", " ").strip()
        if rev_m:
            info["revision"] = rev_m.group(1).replace("_", " ").strip()
    elif info["enumerator"] == "SCSI":
        low = raw.lower()
        if "nvme" in low:
            info["storage_bus"] = "NVMe"
        elif "cdrom" in low:
            info["device_type"] = "cdrom"
            info["is_optical"] = True
        elif "disk" in low:
            info["device_type"] = "disk"

    # Extract instance/serial token (second-to-last segment before #{GUID}, stripping USBSTOR `&0` LUN suffix)
    if len(parts) >= 3:
        cand = parts[-2].strip() if parts[-1].startswith("{") else parts[-1].strip()
        if cand and not cand.startswith("{") and not cand.upper().startswith("VID_") and not cand.upper().startswith("DISK&"):
            info["serial_hint"] = cand
            if info["enumerator"] == "USBSTOR" and "&" in cand:
                base_serial = cand.rsplit("&", 1)[0].strip()
                if base_serial:
                    info["parent_serial_hint"] = base_serial
            elif "&" not in cand:
                info["parent_serial_hint"] = cand
    return info


def _unitmask_to_drives(mask: int) -> list[str]:
    return [f"{chr(65 + i)}:" for i in range(26) if mask & (1 << i)]


def _extract_wm_devicechange_payload(lparam: int) -> tuple[str, Optional[str], Optional[str], list[str]]:
    """Classify DEV_BROADCAST_HDR into ('interface'|'volume'|'unknown', dev_name, class_guid, drive_letters)."""
    if not lparam:
        return "unknown", None, None, []
    try:
        hdr = _DEV_BROADCAST_HDR.from_address(lparam)
        if hdr.dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE:
            dev_name, guid_str = _extract_device_interface_info(lparam)
            return "interface", dev_name, guid_str, []
        if hdr.dbch_devicetype == DBT_DEVTYP_VOLUME:
            vol = _DEV_BROADCAST_VOLUME.from_address(lparam)
            drives = _unitmask_to_drives(int(vol.dbcv_unitmask))
            return "volume", None, None, drives
        return "unknown", None, None, []
    except Exception:
        return "unknown", None, None, []


def translate_wm_devicechange(
    wparam: int,
    dev_name: Optional[str] = None,
    class_guid: Optional[str] = None,
    *,
    broadcast_type: Optional[str] = None,
    drive_letters: Optional[list[str]] = None,
) -> Optional[RawDeviceNotification]:
    """Pure translation helper (unit-testable across all OSes, preserves full native path & interface metadata)."""
    if wparam == DBT_DEVNODES_CHANGED:
        return RawDeviceNotification(
            action="change",
            device_name=dev_name,
            source="windows_wm_devicechange",
            origin=EventOrigin.WINDOWS_NATIVE.value,
            details={"generic_bus_change": True, "wparam": wparam, "raw_path_length": len(dev_name or "")},
        )
    if wparam not in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE):
        return None
    action = "arrival" if wparam == DBT_DEVICEARRIVAL else "removal"
    # RC12: Volume broadcasts (DBT_DEVTYP_VOLUME) are logical mount events, NOT empty physical device arrivals.
    if broadcast_type == "volume":
        drives = list(drive_letters or [])
        label = f"Volume {' '.join(drives)}".strip() if drives else "Logical Volume"
        return RawDeviceNotification(
            action=action,
            device_name=label,
            instance_id=f"VOLUME\\{','.join(drives)}" if drives else None,
            bus_type="VOLUME",
            source="windows_wm_devicechange",
            origin=EventOrigin.WINDOWS_NATIVE.value,
            details={
                "volume_event": True,
                "device_type": "volume",
                "drive_letters": drives,
                "wparam": wparam,
                "raw_path_length": 0,
            },
        )
    # RC12: Ignore untyped empty broadcasts carrying no device interface path.
    if broadcast_type == "unknown" and not dev_name:
        return None
    parsed = parse_windows_device_interface(dev_name, class_guid=class_guid)
    parsed["wparam"] = wparam
    enum = parsed.get("enumerator") or ""
    bus = "USB" if enum in ("USB", "USBSTOR") else (parsed.get("storage_bus") or enum or None)
    friendly = None
    if parsed.get("vendor") or parsed.get("product"):
        friendly = " ".join(p for p in (parsed.get("vendor"), parsed.get("product")) if p).strip()
    return RawDeviceNotification(
        action=action,
        device_name=friendly or dev_name,
        instance_id=dev_name,
        bus_type=bus,
        source="windows_wm_devicechange",
        origin=EventOrigin.WINDOWS_NATIVE.value,
        details=parsed,
    )


def translate_wm_powerbroadcast(wparam: int) -> Optional[RawDeviceNotification]:
    if wparam == PBT_APMSUSPEND:
        return RawDeviceNotification(action="suspend", source="windows_power")
    if wparam in (PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND):
        return RawDeviceNotification(action="resume", source="windows_power")
    return None


def _extract_device_interface_info(lparam: int) -> tuple[Optional[str], Optional[str]]:
    """Safely read complete `dbcc_name` and `dbcc_classguid` from DEV_BROADCAST_DEVICEINTERFACE_W pointer."""
    if not lparam:
        return None, None
    try:
        hdr = _DEV_BROADCAST_DEVICEINTERFACE_W.from_address(lparam)
        if hdr.dbcc_devicetype != DBT_DEVTYP_DEVICEINTERFACE:
            return None, None
        name_addr = lparam + _DEV_BROADCAST_DEVICEINTERFACE_W.dbcc_name.offset
        dev_name = ctypes.wstring_at(name_addr) or None
        guid_str = _format_win_guid(hdr.dbcc_classguid)
        return dev_name, guid_str
    except Exception:
        return None, None


def _extract_device_interface_name(lparam: int) -> Optional[str]:
    """Backward-compatible wrapper returning only `dbcc_name`."""
    dev_name, _guid = _extract_device_interface_info(lparam)
    return dev_name


class WindowsDeviceListener:
    """Hidden top-level Win32 window with explicit RegisterDeviceNotificationW interface filters.

    Unlike HWND_MESSAGE, a hidden top-level window reliably receives broadcast
    WM_DEVICECHANGE and WM_POWERBROADCAST notifications. Never reports native
    monitoring as verified until an actual native event is received.
    """

    name = "windows_device_listener"

    def __init__(self, callback: Callable[[RawDeviceNotification], None]) -> None:
        self._callback = callback
        self._thread: Optional[threading.Thread] = None
        self._hwnd: Optional[int] = None
        self._notify_handles: list[int] = []
        self._running = False
        self.available = platform.system().lower() == "windows"
        self.window_mode = "hidden_top_level"
        self.status = "stopped"
        self.registered = False
        self.registered_classes: list[str] = []
        self.failed_classes: dict[str, str] = {}
        self.native_event_count = 0
        self.failed_callbacks = 0
        self.last_native_event_at: Optional[str] = None
        self.last_native_event_desc: Optional[str] = None
        self.last_error: Optional[str] = None

    def diagnostics(self) -> dict[str, Any]:
        return {
            "listener_registered": self.registered,
            "listener_running": self.status == "running",
            "window_mode": self.window_mode,
            "notification_source": "RegisterDeviceNotificationW + hidden top-level WM_DEVICECHANGE",
            "registered_classes": list(self.registered_classes),
            "failed_classes": dict(self.failed_classes),
            "native_event_count": self.native_event_count,
            "last_native_event_at": self.last_native_event_at,
            "last_native_event_desc": self.last_native_event_desc,
            "failed_callbacks": self.failed_callbacks,
            "verified_by_event": self.native_event_count > 0,
            "status": self.status,
            "last_error": self.last_error,
        }

    def start(self) -> bool:
        if not self.available:
            self.status = "unavailable_platform"
            self.last_error = "WindowsDeviceListener is only available on Windows."
            return False
        if self._running:
            return True
        self._running = True
        ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, args=(ready,), daemon=True, name="win-device-listener")
        self._thread.start()
        ready.wait(timeout=3.0)
        return self.status == "running"

    def stop(self) -> None:
        self._running = False
        if self._hwnd is not None:
            try:
                import win32con  # type: ignore
                import win32gui  # type: ignore
                win32gui.PostMessage(self._hwnd, win32con.WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=3.0)
            self._thread = None
        self.status = "stopped"
        self.registered = False

    def _register_interfaces(self, hwnd: int) -> None:
        user32 = ctypes.windll.user32
        user32.RegisterDeviceNotificationW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        user32.RegisterDeviceNotificationW.restype = wintypes.HANDLE
        self.registered_classes.clear()
        self.failed_classes.clear()

        for label, guid_str in DEVICE_INTERFACE_GUIDS.items():
            flt = _DEV_BROADCAST_DEVICEINTERFACE_W()
            flt.dbcc_size = ctypes.sizeof(_DEV_BROADCAST_DEVICEINTERFACE_W)
            flt.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE
            flt.dbcc_classguid = _uuid_to_win_guid(guid_str)
            handle = user32.RegisterDeviceNotificationW(
                hwnd, ctypes.byref(flt), DEVICE_NOTIFY_WINDOW_HANDLE
            )
            if handle:
                self._notify_handles.append(int(handle))
                self.registered_classes.append(label)
            else:
                self.failed_classes[label] = f"GetLastError={ctypes.get_last_error()}"
        self.registered = len(self.registered_classes) > 0

    def _unregister_interfaces(self) -> None:
        if not self._notify_handles:
            return
        try:
            user32 = ctypes.windll.user32
            user32.UnregisterDeviceNotification.argtypes = [wintypes.HANDLE]
            user32.UnregisterDeviceNotification.restype = wintypes.BOOL
            for h in self._notify_handles:
                try:
                    user32.UnregisterDeviceNotification(h)
                except Exception:
                    pass
        finally:
            self._notify_handles.clear()
            self.registered = False

    def _dispatch_safe(self, notif: RawDeviceNotification) -> None:
        self.native_event_count += 1
        self.last_native_event_at = utc_now_iso()
        self.last_native_event_desc = f"{notif.action}: {notif.device_name or 'bus-change'}"
        try:
            self._callback(notif)
        except Exception:
            self.failed_callbacks += 1
            logger.exception("Native device callback failed")

    def _run_loop(self, ready: threading.Event) -> None:
        try:
            import win32con  # type: ignore
            import win32gui  # type: ignore
        except ImportError as exc:
            self.status = "unavailable_dependency"
            self.last_error = f"pywin32 unavailable: {exc}"
            ready.set()
            return

        class_name = f"CyberShieldDevListener_{threading.get_ident()}"

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_DEVICECHANGE:
                if wparam in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE):
                    btype, dev_name, class_guid, drives = _extract_wm_devicechange_payload(lparam)
                    notif = translate_wm_devicechange(
                        wparam,
                        dev_name=dev_name,
                        class_guid=class_guid,
                        broadcast_type=btype,
                        drive_letters=drives,
                    )
                else:
                    notif = translate_wm_devicechange(wparam)
                if notif:
                    self._dispatch_safe(notif)
            elif msg == WM_POWERBROADCAST:
                notif = translate_wm_powerbroadcast(wparam)
                if notif:
                    self._dispatch_safe(notif)
            elif msg == WM_CLOSE:
                self._unregister_interfaces()
                win32gui.DestroyWindow(hwnd)
                return 0
            elif msg == WM_DESTROY:
                win32gui.PostQuitMessage(0)
                return 0
            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

        try:
            wc = win32gui.WNDCLASS()
            wc.lpfnWndProc = _wnd_proc
            wc.lpszClassName = class_name
            atom = win32gui.RegisterClass(wc)
            # Hidden TOP-LEVEL window (NOT HWND_MESSAGE) so broadcast WM_DEVICECHANGE/WM_POWERBROADCAST work
            self._hwnd = win32gui.CreateWindowEx(
                0, atom, "CyberShieldDeviceListener", win32con.WS_OVERLAPPED,
                0, 0, 0, 0, 0, 0, 0, None,
            )
            self._register_interfaces(self._hwnd)
            self.status = "running"
            ready.set()
            win32gui.PumpMessages()
        except Exception as exc:
            self.status = "failed"
            self.last_error = str(exc)
            logger.exception("WindowsDeviceListener failed: %s", exc)
            self._dispatch_safe(RawDeviceNotification(action="collector_error", source="windows_wm_devicechange", details={"error": str(exc)}))
            ready.set()
        finally:
            self._unregister_interfaces()
            self._hwnd = None
            try:
                win32gui.UnregisterClass(class_name, None)
            except Exception:
                pass
