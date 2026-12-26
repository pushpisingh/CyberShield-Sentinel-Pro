"""Fast Windows collector using in-process COM WMI (~1.5s) + static/dynamic cache + PowerShell fallback."""

from __future__ import annotations

import gc
import json
import platform
import re
import subprocess
import time
from typing import Any, Optional

import psutil

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.time_utils import utc_now_iso
from cybershield.models.schemas import DeviceRecord, NetworkAssetRecord

_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", re.IGNORECASE)
_PCI_VEN_DEV_RE = re.compile(r"VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})", re.IGNORECASE)
_REV_RE = re.compile(r"REV_([0-9A-Fa-f]{2,4})", re.IGNORECASE)
_ARP_LINE_RE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)")

_BATCHED_CIM_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$out = @{}
$out.cs = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, Name, TotalPhysicalMemory
$out.bb = Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer, Product, SerialNumber, Version
$out.bios = Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, SerialNumber, ReleaseDate, Version
$out.cpu = @(Get-CimInstance Win32_Processor | Select-Object Name, Manufacturer, ProcessorId, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed)
$out.ram = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Manufacturer, PartNumber, SerialNumber, Capacity, Speed, DeviceLocator, BankLabel)
$out.gpu = @(Get-CimInstance Win32_VideoController | Select-Object Name, AdapterCompatibility, DriverVersion, PNPDeviceID, VideoProcessor)
$out.disk = @(Get-CimInstance Win32_DiskDrive | Select-Object Model, Manufacturer, SerialNumber, InterfaceType, MediaType, Size, FirmwareRevision, PNPDeviceID, DeviceID)
$out.net = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.Name } | Select-Object Name, Manufacturer, MACAddress, AdapterType, PNPDeviceID, PhysicalAdapter, NetEnabled, Speed, ServiceName)
$out.enclosure = @(Get-CimInstance Win32_SystemEnclosure | Select-Object Manufacturer, SerialNumber, SecurityStatus, ChassisTypes, SMBIOSAssetTag)
$out.pnp = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.Present -ne $false } | Select-Object -First 400 Name, Manufacturer, DeviceID, PNPClass, ClassGuid, Service, Status, Present)
$out | ConvertTo-Json -Depth 4 -Compress
"""


def _extract_ids(device_id: Optional[str]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if not device_id:
        return None, None, None
    vid = pid = rev = None
    m = _VID_PID_RE.search(device_id)
    if m:
        vid, pid = m.group(1).upper(), m.group(2).upper()
    else:
        pm = _PCI_VEN_DEV_RE.search(device_id)
        if pm:
            vid, pid = pm.group(1).upper(), pm.group(2).upper()
    rm = _REV_RE.search(device_id)
    if rm:
        rev = rm.group(1).upper()
    return vid, pid, rev


def _classify_pnp(item: dict[str, Any]) -> tuple[str, Optional[str]]:
    dev_id = str(item.get("DeviceID") or "").upper()
    pnp_cls = str(item.get("PNPClass") or "").lower()
    name = str(item.get("Name") or "").lower()

    if dev_id.startswith("USB\\"):
        bus = "USB"
    elif dev_id.startswith("PCI\\"):
        bus = "PCIe"
    elif dev_id.startswith("BTH"):
        bus = "Bluetooth"
    elif dev_id.startswith("ACPI\\"):
        bus = "ACPI"
    elif dev_id.startswith("HID\\"):
        bus = "HID"
    elif dev_id.startswith("ROOT\\"):
        bus = "Virtual"
    else:
        bus = None

    if "root hub" in name or "usb hub" in name or "generic hub" in name:
        return "usb_hub", bus or "USB"
    if "composite device" in name:
        return "usb_composite", bus or "USB"
    if "tether" in name or "rndis" in name or "remote ndis" in name:
        return "usb_tethering", bus or "USB"
    if pnp_cls == "keyboard" or "keyboard" in name:
        # Built-in ACPI/PS2 keyboards are NOT USB devices
        if bus == "ACPI" or "ps/2" in name or "ps2" in name:
            return "internal_keyboard", bus or "ACPI"
        return "usb_keyboard", bus
    if pnp_cls == "mouse" or "mouse" in name or "synaptics" in name or "touchpad" in name or "pointing device" in name:
        if bus == "ACPI" or "synaptics" in name or "touchpad" in name or "ps/2" in name:
            return "internal_touchpad", bus or "ACPI"
        return "usb_mouse", bus
    if pnp_cls == "camera" or "webcam" in name or "camera" in name:
        return ("usb_camera" if bus == "USB" else "camera"), bus
    if "microphone" in name:
        return ("usb_microphone" if bus == "USB" else "microphone"), bus
    if pnp_cls == "bluetooth" or bus == "Bluetooth":
        return ("usb_bluetooth" if bus == "USB" else "bluetooth_peripheral"), bus
    if pnp_cls == "net":
        return ("usb_network" if bus == "USB" else "network_controller"), bus
    if pnp_cls in ("scsiadapter", "hdc"):
        return "storage_controller", bus
    if pnp_cls in ("media", "audioendpoint"):
        return "audio_controller", bus
    if pnp_cls == "monitor":
        return "monitor", bus
    if pnp_cls == "smartcardreader":
        return "smart_card_reader", bus
    if pnp_cls == "biometric":
        return "biometric", bus
    if pnp_cls == "ports":
        return ("usb_serial" if bus == "USB" else "pci_device"), bus
    if pnp_cls == "diskdrive":
        return ("usb_storage" if bus == "USB" else "storage"), bus
    if "card reader" in name:
        return "usb_card_reader", bus or "USB"
    if "printer" in name:
        return ("usb_printer" if bus == "USB" else "printer"), bus
    if "scanner" in name:
        return ("usb_scanner" if bus == "USB" else "scanner"), bus
    if "thunderbolt" in name:
        return "thunderbolt", bus
    if bus == "USB":
        return "usb_unknown", "USB"
    if bus == "HID":
        return "hid_interface", "HID"
    if bus == "PCIe":
        return "pci_device", "PCIe"
    if pnp_cls in ("unknown", ""):
        return "unknown", bus
    return "unknown", bus


def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s.lower() in ("to be filled by o.e.m.", "default string", "none", "n/a", "unknown", "00000000"):
        return None
    return s


def _collect_fast_arp() -> list[NetworkAssetRecord]:
    """Read IPv4 neighbor cache via `arp -a` (~40ms) without spawning PowerShell."""
    now = utc_now_iso()
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True, text=True, timeout=5, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return []
    records: list[NetworkAssetRecord] = []
    for line in (proc.stdout or "").splitlines():
        m = _ARP_LINE_RE.match(line)
        if not m:
            continue
        ip, mac, kind = m.group(1), m.group(2).replace("-", ":").upper(), m.group(3)
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
            continue
        is_rand = bool(int(mac.split(":")[0], 16) & 0x02)
        records.append(NetworkAssetRecord(
            ip_address=ip, mac_address=mac, observation_source="windows_arp_table",
            first_observed=now, last_observed=now, is_randomized_mac=is_rand,
            metadata={"entry_type": kind},
        ))
    return records


def _normalize_neighbor_payload(payload: Any) -> list[NetworkAssetRecord]:
    """Normalize neighbors supplied by COM or CIM WMI payloads."""
    if not isinstance(payload, list):
        return []
    now = utc_now_iso()
    records: list[NetworkAssetRecord] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("IPAddress") or "").strip()
        mac = str(item.get("LinkLayerAddress") or "").strip().replace("-", ":").upper()
        if not ip or not mac:
            continue
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
            continue
        is_rand = bool(int(mac.split(":")[0], 16) & 0x02)
        records.append(NetworkAssetRecord(
            ip_address=ip,
            mac_address=mac,
            observation_source="windows_arp_table",
            first_observed=now,
            last_observed=now,
            is_randomized_mac=is_rand,
            metadata={
                "entry_type": str(item.get("State") or ""),
                "interface_alias": str(item.get("InterfaceAlias") or ""),
            },
        ))
    return records


def _query_wmi_in_process(include_static: bool = True, skip_tpm: bool = False) -> Optional[dict[str, Any]]:
    """Fast in-process COM WMI collector (~1.5s full / ~1.0s dynamic) with clean COM teardown."""
    try:
        import pythoncom  # type: ignore
        import win32com.client  # type: ignore
    except ImportError:
        return None

    def _row_dict(obj: Any, attrs: tuple[str, ...]) -> dict[str, Any]:
        d: dict[str, Any] = {}
        for a in attrs:
            try:
                d[a] = getattr(obj, a, None)
            except Exception:
                d[a] = None
        return d

    pythoncom.CoInitialize()
    try:
        def _inner() -> dict[str, Any]:
            wmi = win32com.client.GetObject("winmgmts:")
            out: dict[str, Any] = {}
            if include_static:
                cs_rows = list(wmi.ExecQuery("SELECT Manufacturer,Model,Name,TotalPhysicalMemory FROM Win32_ComputerSystem"))
                out["cs"] = _row_dict(cs_rows[0], ("Manufacturer", "Model", "Name", "TotalPhysicalMemory")) if cs_rows else {}
                bb_rows = list(wmi.ExecQuery("SELECT Manufacturer,Product,SerialNumber,Version FROM Win32_BaseBoard"))
                out["bb"] = _row_dict(bb_rows[0], ("Manufacturer", "Product", "SerialNumber", "Version")) if bb_rows else {}
                bios_rows = list(wmi.ExecQuery("SELECT Manufacturer,SMBIOSBIOSVersion,SerialNumber,ReleaseDate,Version FROM Win32_BIOS"))
                out["bios"] = _row_dict(bios_rows[0], ("Manufacturer", "SMBIOSBIOSVersion", "SerialNumber", "ReleaseDate", "Version")) if bios_rows else {}
                out["cpu"] = [_row_dict(r, ("Name", "Manufacturer", "ProcessorId", "NumberOfCores", "NumberOfLogicalProcessors", "MaxClockSpeed")) for r in wmi.ExecQuery("SELECT Name,Manufacturer,ProcessorId,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed FROM Win32_Processor")]
                out["ram"] = [_row_dict(r, ("Manufacturer", "PartNumber", "SerialNumber", "Capacity", "Speed", "DeviceLocator", "BankLabel")) for r in wmi.ExecQuery("SELECT Manufacturer,PartNumber,SerialNumber,Capacity,Speed,DeviceLocator,BankLabel FROM Win32_PhysicalMemory")]
                out["enclosure"] = [_row_dict(r, ("Manufacturer", "SerialNumber", "SecurityStatus", "ChassisTypes", "SMBIOSAssetTag")) for r in wmi.ExecQuery("SELECT Manufacturer,SerialNumber,SecurityStatus,ChassisTypes,SMBIOSAssetTag FROM Win32_SystemEnclosure")]

            out["gpu"] = [_row_dict(r, ("Name", "AdapterCompatibility", "DriverVersion", "PNPDeviceID", "VideoProcessor")) for r in wmi.ExecQuery("SELECT Name,AdapterCompatibility,DriverVersion,PNPDeviceID,VideoProcessor FROM Win32_VideoController")]
            out["disk"] = [_row_dict(r, ("Model", "Manufacturer", "SerialNumber", "InterfaceType", "MediaType", "Size", "FirmwareRevision", "PNPDeviceID", "DeviceID")) for r in wmi.ExecQuery("SELECT Model,Manufacturer,SerialNumber,InterfaceType,MediaType,Size,FirmwareRevision,PNPDeviceID,DeviceID FROM Win32_DiskDrive")]
            out["net"] = [_row_dict(r, ("Name", "Manufacturer", "MACAddress", "AdapterType", "PNPDeviceID", "PhysicalAdapter", "NetEnabled", "Speed", "ServiceName")) for r in wmi.ExecQuery("SELECT Name,Manufacturer,MACAddress,AdapterType,PNPDeviceID,PhysicalAdapter,NetEnabled,Speed,ServiceName FROM Win32_NetworkAdapter WHERE Name IS NOT NULL")]
            out["pnp"] = [_row_dict(r, ("Name", "Manufacturer", "DeviceID", "PNPClass", "ClassGuid", "Service", "Status", "Present")) for r in wmi.ExecQuery("SELECT Name,Manufacturer,DeviceID,PNPClass,ClassGuid,Service,Status,Present FROM Win32_PnPEntity WHERE Present = TRUE")]
            return out

        payload = _inner()
        # Query TPM only if not cached as access-denied within perm_retry_ttl
        if skip_tpm:
            payload["tpm"] = {"present": None, "reason": "Access denied (cached; will retry after TTL)"}
        else:
            try:
                tpm_svc = win32com.client.GetObject(r"winmgmts:\\.\root\CIMV2\Security\MicrosoftTpm")
                tpms = list(tpm_svc.ExecQuery("SELECT IsEnabled_InitialValue,IsActivated_InitialValue,SpecVersion,ManufacturerIdTxt FROM Win32_Tpm"))
                if tpms:
                    t = tpms[0]
                    payload["tpm"] = {
                        "present": True,
                        "enabled": getattr(t, "IsEnabled_InitialValue", None),
                        "activated": getattr(t, "IsActivated_InitialValue", None),
                        "spec": getattr(t, "SpecVersion", None),
                        "manufacturer_id": getattr(t, "ManufacturerIdTxt", None),
                    }
                else:
                    payload["tpm"] = {"present": False, "reason": "No TPM instance returned"}
                del tpms, tpm_svc
            except Exception as exc:
                payload["tpm"] = {"present": None, "reason": str(exc)}
        return payload
    except Exception:
        return None
    finally:
        try:
            pythoncom.CoUninitialize()
        except Exception:
            pass


class WindowsHardwareCollector(BaseHardwareCollector):
    """Optimized Windows collector: in-process COM WMI + static inventory TTL cache + PowerShell fallback."""

    name = "windows_wmi_com"

    def __init__(self, endpoint_id: str = "local", static_cache_ttl_sec: float = 300.0, perm_retry_ttl_sec: float = 600.0) -> None:
        super().__init__(endpoint_id=endpoint_id)
        self._static_ttl = max(0.0, static_cache_ttl_sec)
        self._perm_retry_ttl = max(0.0, perm_retry_ttl_sec)
        self._static_cache: dict[str, Any] = {}
        self._static_cached_at: float = 0.0
        # Permission capability cache avoids repeating expensive access-denied TPM/SecureBoot calls
        self._denied_cache: dict[str, tuple[str, float]] = {}
        self.last_scan_duration_sec: float = 0.0
        self.last_source_backend: str = "none"

    def invalidate_static_cache(self) -> None:
        self._static_cache.clear()
        self._static_cached_at = 0.0
        self._denied_cache.clear()

    def collect(self, force_static: bool = False) -> CollectionResult:
        t0 = time.perf_counter()
        now = utc_now_iso()
        need_static = force_static or not self._static_cache or (time.monotonic() - self._static_cached_at) > self._static_ttl

        result = CollectionResult(
            host_info={
                "hostname": platform.node(),
                "os_name": "Windows",
                "os_version": platform.version(),
                "architecture": platform.machine(),
            },
            collected_at=now,
        )

        # Primary fast path: in-process COM WMI (~1.5s full / ~1.0s dynamic)
        payload = self._query_primary(include_static=need_static)
        if payload is not None:
            self.last_source_backend = "windows_wmi_com"
            result.active_sources.append("windows_wmi_com")
            if need_static:
                for k in ("cs", "bb", "bios", "cpu", "ram", "enclosure"):
                    if k in payload:
                        self._static_cache[k] = payload[k]
                self._static_cached_at = time.monotonic()
            else:
                for k, v in self._static_cache.items():
                    payload.setdefault(k, v)
        else:
            # Automatic fallback to PowerShell batched CIM
            payload = self._run_batched_cim()
            if payload is None:
                result.unavailable_sources["windows_cim"] = "COM WMI and PowerShell CIM queries both failed; fell back to psutil."
                fallback = super().collect()
                result.devices = fallback.devices
                result.active_sources = fallback.active_sources
                self.last_scan_duration_sec = round(time.perf_counter() - t0, 3)
                return result
            self.last_source_backend = "windows_cim_ps_fallback"
            result.active_sources.append("windows_cim")

        result.active_sources.append("psutil")
        result.devices = self._normalize_payload(payload, now, result)

        # Fast arp -a neighbor lookup (~40ms)
        neighbors = _collect_fast_arp()
        if not neighbors:
            neighbors = _normalize_neighbor_payload(payload.get("neighbors"))
        if neighbors:
            result.active_sources.append("windows_arp_table")
        result.network_neighbors = neighbors

        self.last_scan_duration_sec = round(time.perf_counter() - t0, 3)
        return result

    def _query_primary(self, include_static: bool) -> Optional[dict[str, Any]]:
        now_m = time.monotonic()
        cached_tpm = self._denied_cache.get("tpm")
        skip_tpm = bool(cached_tpm and (now_m - cached_tpm[1]) < self._perm_retry_ttl)
        payload = _query_wmi_in_process(include_static=include_static, skip_tpm=skip_tpm)
        if payload and not skip_tpm:
            tpm = payload.get("tpm") or {}
            reason = str(tpm.get("reason") or "")
            if tpm.get("present") is None and ("0x80041003" in reason or "denied" in reason.lower()):
                self._denied_cache["tpm"] = (reason, now_m)
        return payload

    def _run_batched_cim(self) -> Optional[dict[str, Any]]:
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _BATCHED_CIM_SCRIPT],
                capture_output=True, text=True, timeout=35, check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            return None
        raw = (proc.stdout or "").strip()
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def _normalize_payload(self, payload: dict[str, Any], now: str, result: CollectionResult) -> list[DeviceRecord]:
        devices: list[DeviceRecord] = []
        seen_ids: set[str] = set()

        def add_dev(dev: DeviceRecord) -> None:
            key = dev.instance_id or f"{dev.hardware_class}:{dev.name}:{dev.serial_number}"
            if key in seen_ids:
                return
            seen_ids.add(key)
            devices.append(dev)

        cs = payload.get("cs") or {}
        if isinstance(cs, dict):
            result.host_info["manufacturer"] = _clean(cs.get("Manufacturer"))
            result.host_info["model"] = _clean(cs.get("Model"))

        bb = payload.get("bb")
        if isinstance(bb, dict) and bb:
            add_dev(DeviceRecord(
                name=_clean(bb.get("Product")) or "System Motherboard",
                manufacturer=_clean(bb.get("Manufacturer")),
                model=_clean(bb.get("Product")),
                serial_number=_clean(bb.get("SerialNumber")),
                hardware_revision=_clean(bb.get("Version")),
                hardware_class="motherboard", bus_type="System",
                instance_id=f"BASEBOARD:{_clean(bb.get('SerialNumber')) or _clean(bb.get('Product')) or 'MB0'}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
            ))

        bios = payload.get("bios")
        if isinstance(bios, dict) and bios:
            bios_ver = _clean(bios.get("SMBIOSBIOSVersion")) or _clean(bios.get("Version"))
            result.host_info["bios_version"] = bios_ver
            add_dev(DeviceRecord(
                name=f"BIOS/UEFI {bios_ver or ''}".strip(),
                manufacturer=_clean(bios.get("Manufacturer")),
                firmware_version=bios_ver,
                serial_number=_clean(bios.get("SerialNumber")),
                hardware_class="bios_uefi", bus_type="Firmware",
                instance_id=f"BIOS:{bios_ver or 'UEFI0'}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
                metadata={"release_date": str(bios.get("ReleaseDate") or "")},
            ))

        for idx, cpu in enumerate(payload.get("cpu") or []):
            if not isinstance(cpu, dict):
                continue
            add_dev(DeviceRecord(
                name=_clean(cpu.get("Name")) or f"Processor {idx}",
                manufacturer=_clean(cpu.get("Manufacturer")),
                serial_number=_clean(cpu.get("ProcessorId")),
                hardware_class="processor", bus_type="Socket",
                instance_id=f"CPU:{_clean(cpu.get('ProcessorId')) or idx}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
                metadata={"cores": cpu.get("NumberOfCores"), "logical_processors": cpu.get("NumberOfLogicalProcessors"), "max_clock_mhz": cpu.get("MaxClockSpeed")},
            ))

        for idx, ram in enumerate(payload.get("ram") or []):
            if not isinstance(ram, dict):
                continue
            try:
                cap_bytes = int(ram.get("Capacity")) if ram.get("Capacity") is not None else None
            except (TypeError, ValueError):
                cap_bytes = None
            gb_txt = f"{round(cap_bytes / (1024 ** 3), 1)} GB" if cap_bytes else ""
            locator = _clean(ram.get("DeviceLocator")) or _clean(ram.get("BankLabel")) or f"SLOT{idx}"
            add_dev(DeviceRecord(
                name=f"RAM {gb_txt} ({locator})".strip(),
                manufacturer=_clean(ram.get("Manufacturer")),
                model=_clean(ram.get("PartNumber")),
                serial_number=_clean(ram.get("SerialNumber")),
                hardware_class="ram", bus_type="DDR", port_info=locator,
                storage_capacity_bytes=cap_bytes,
                instance_id=f"RAM:{locator}:{_clean(ram.get('SerialNumber')) or idx}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
                metadata={"speed_mhz": ram.get("Speed"), "locator": locator},
            ))

        for gpu in payload.get("gpu") or []:
            if not isinstance(gpu, dict):
                continue
            pnp_id = _clean(gpu.get("PNPDeviceID"))
            vid, pid, rev = _extract_ids(pnp_id)
            add_dev(DeviceRecord(
                name=_clean(gpu.get("Name")) or "Graphics Adapter",
                manufacturer=_clean(gpu.get("AdapterCompatibility")),
                model=_clean(gpu.get("VideoProcessor")),
                vendor_id=vid, product_id=pid, hardware_revision=rev,
                driver_version=_clean(gpu.get("DriverVersion")),
                instance_id=pnp_id or f"GPU:{gpu.get('Name')}",
                hardware_class="graphics", bus_type="PCIe",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
            ))

        for disk in payload.get("disk") or []:
            if not isinstance(disk, dict):
                continue
            iface = str(disk.get("InterfaceType") or "").upper()
            media = str(disk.get("MediaType") or "").lower()
            hw_cls = "usb_storage" if ("USB" in iface or "removable" in media) else "storage"
            try:
                size_bytes = int(disk.get("Size")) if disk.get("Size") is not None else None
            except (TypeError, ValueError):
                size_bytes = None
            pnp_id = _clean(disk.get("PNPDeviceID"))
            add_dev(DeviceRecord(
                name=_clean(disk.get("Model")) or "Storage Drive",
                manufacturer=_clean(disk.get("Manufacturer")),
                model=_clean(disk.get("Model")),
                serial_number=_clean(disk.get("SerialNumber")),
                firmware_version=_clean(disk.get("FirmwareRevision")),
                hardware_class=hw_cls, bus_type=iface or None,
                connection_type=_clean(disk.get("MediaType")),
                storage_capacity_bytes=size_bytes, os_path=_clean(disk.get("DeviceID")),
                instance_id=pnp_id or f"DISK:{_clean(disk.get('SerialNumber')) or disk.get('Model')}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
            ))

        for nic in payload.get("net") or []:
            if not isinstance(nic, dict):
                continue
            mac = _clean(nic.get("MACAddress"))
            pnp_id = _clean(nic.get("PNPDeviceID"))
            if not nic.get("PhysicalAdapter") and not mac:
                continue
            vid, pid, rev = _extract_ids(pnp_id)
            bus = "USB" if (pnp_id and pnp_id.upper().startswith("USB")) else ("Virtual" if not nic.get("PhysicalAdapter") else "PCIe")
            hw_cls = "usb_network" if bus == "USB" else "network_controller"
            add_dev(DeviceRecord(
                name=_clean(nic.get("Name")) or "Network Adapter",
                manufacturer=_clean(nic.get("Manufacturer")),
                vendor_id=vid, product_id=pid, hardware_revision=rev,
                mac_address=mac.replace("-", ":").upper() if mac else None,
                hardware_class=hw_cls, bus_type=bus,
                connected=bool(nic.get("NetEnabled", True)) if nic.get("NetEnabled") is not None else True,
                instance_id=pnp_id or f"NIC:{nic.get('Name')}",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
                metadata={"physical": bool(nic.get("PhysicalAdapter")), "speed_bps": nic.get("Speed"), "service": nic.get("ServiceName")},
            ))

        for enc in payload.get("enclosure") or []:
            if not isinstance(enc, dict):
                continue
            sec_status = enc.get("SecurityStatus")
            add_dev(DeviceRecord(
                name="System Chassis / Enclosure Sensor",
                manufacturer=_clean(enc.get("Manufacturer")),
                serial_number=_clean(enc.get("SerialNumber")),
                hardware_class="chassis_intrusion", bus_type="SMBIOS",
                asset_tag=_clean(enc.get("SMBIOSAssetTag")),
                instance_id="CHASSIS:SMBIOS0",
                endpoint_id=self.endpoint_id, monitoring_source=self.last_source_backend,
                first_observed=now, last_observed=now,
                metadata={"security_status_code": sec_status, "intrusion_active": sec_status in (5,), "chassis_types": enc.get("ChassisTypes")},
            ))

        # Secure Boot — report honest status when absent/non-elevated
        sb = payload.get("secure_boot")
        if sb is None or str(sb).startswith("UNAVAILABLE:"):
            reason = str(sb).replace("UNAVAILABLE:", "", 1).strip() if sb else "Requires elevated read privilege or UEFI firmware"
            result.unavailable_sources["secure_boot"] = reason
            add_dev(DeviceRecord(
                name="UEFI Secure Boot Status", hardware_class="secure_boot", bus_type="UEFI",
                instance_id="UEFI:SECUREBOOT", integrity_status="unverified",
                endpoint_id=self.endpoint_id, monitoring_source="windows_uefi",
                first_observed=now, last_observed=now, metadata={"state": "unavailable", "reason": reason},
            ))
        else:
            enabled = str(sb).strip().lower() == "true"
            result.active_sources.append("secure_boot")
            add_dev(DeviceRecord(
                name="UEFI Secure Boot Status", hardware_class="secure_boot", bus_type="UEFI",
                instance_id="UEFI:SECUREBOOT", integrity_status="verified" if enabled else "unverified",
                endpoint_id=self.endpoint_id, monitoring_source="windows_uefi",
                first_observed=now, last_observed=now, metadata={"state": "enabled" if enabled else "disabled"},
            ))

        tpm = payload.get("tpm") or {}
        if isinstance(tpm, dict) and tpm.get("present") is True:
            result.active_sources.append("tpm")
            add_dev(DeviceRecord(
                name="Trusted Platform Module (TPM)",
                manufacturer=_clean(tpm.get("manufacturer_id")),
                firmware_version=_clean(tpm.get("spec")),
                hardware_class="tpm", bus_type="LPC/SPI",
                instance_id="SECURITY:TPM0",
                integrity_status="verified" if tpm.get("enabled") else "unverified",
                endpoint_id=self.endpoint_id, monitoring_source="windows_tpm",
                first_observed=now, last_observed=now, metadata=tpm,
            ))
        else:
            reason = str(tpm.get("reason", "TPM not present or access denied")) if isinstance(tpm, dict) else "TPM unavailable"
            result.unavailable_sources["tpm"] = reason.replace("UNAVAILABLE:", "", 1).strip()

        for item in payload.get("pnp") or []:
            if not isinstance(item, dict):
                continue
            dev_id = _clean(item.get("DeviceID"))
            if not dev_id:
                continue
            hw_cls, bus = _classify_pnp(item)
            if hw_cls == "unknown" and bus in ("ACPI", "Virtual", None) and item.get("Status") == "OK":
                continue
            vid, pid, rev = _extract_ids(dev_id)
            add_dev(DeviceRecord(
                name=_clean(item.get("Name")) or f"Unidentified Device ({dev_id[:24]})",
                manufacturer=_clean(item.get("Manufacturer")),
                vendor_id=vid, product_id=pid, hardware_revision=rev,
                instance_id=dev_id, hardware_class=hw_cls,
                device_subclass=_clean(item.get("PNPClass")), bus_type=bus,
                endpoint_id=self.endpoint_id, monitoring_source="windows_pnp",
                first_observed=now, last_observed=now,
                capabilities=[s for s in [item.get("Service")] if s],
                metadata={"status": item.get("Status"), "class_guid": item.get("ClassGuid")},
            ))

        try:
            batt = psutil.sensors_battery()
            if batt is not None:
                add_dev(DeviceRecord(
                    name="System Battery", hardware_class="battery", bus_type="ACPI",
                    instance_id="BATT0", endpoint_id=self.endpoint_id, monitoring_source="psutil",
                    first_observed=now, last_observed=now,
                    metadata={"percent": batt.percent, "power_plugged": batt.power_plugged},
                ))
        except Exception:
            pass

        return devices
