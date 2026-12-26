"""Linux read-only collector using sysfs, procfs, pyudev (optional), and /proc/net/arp."""

from __future__ import annotations

import platform
from pathlib import Path
from typing import Optional

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.time_utils import utc_now_iso
from cybershield.models.schemas import DeviceRecord, NetworkAssetRecord


def _read_text(path: Path) -> Optional[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        return text or None
    except OSError:
        return None


def parse_proc_arp(content: str) -> list[NetworkAssetRecord]:
    """Parse Linux /proc/net/arp contents into NetworkAssetRecord objects."""
    now = utc_now_iso()
    records: list[NetworkAssetRecord] = []
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, flags, mac, _mask, iface = parts[:6]
        norm_mac = mac.upper()
        if flags == "0x0" or norm_mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            continue
        is_rand = bool(int(norm_mac.split(":")[0], 16) & 0x02)
        records.append(
            NetworkAssetRecord(
                ip_address=ip,
                mac_address=norm_mac,
                observation_source="linux_proc_arp",
                first_observed=now,
                last_observed=now,
                is_randomized_mac=is_rand,
                metadata={"interface": iface},
            )
        )
    return records


class LinuxHardwareCollector(BaseHardwareCollector):
    """Read-only Linux collector reading DMI/sysfs, USB sysfs, block devices, TPM, and /proc/net/arp."""

    name = "linux_sysfs"

    def __init__(self, endpoint_id: str = "local", sys_root: Path = Path("/sys"), proc_root: Path = Path("/proc")) -> None:
        super().__init__(endpoint_id=endpoint_id)
        self.sys_root = sys_root
        self.proc_root = proc_root

    def collect(self) -> CollectionResult:
        now = utc_now_iso()
        result = CollectionResult(
            host_info={
                "hostname": platform.node(),
                "os_name": "Linux",
                "os_version": platform.release(),
                "architecture": platform.machine(),
            },
            collected_at=now,
        )
        devices: list[DeviceRecord] = []
        result.active_sources.append("psutil")
        base_res = super().collect()
        devices.extend(base_res.devices)

        # DMI motherboard & BIOS
        dmi = self.sys_root / "class" / "dmi" / "id"
        if dmi.exists():
            result.active_sources.append("linux_sysfs_dmi")
            board_name = _read_text(dmi / "board_name")
            if board_name:
                devices.append(
                    DeviceRecord(
                        name=board_name,
                        manufacturer=_read_text(dmi / "board_vendor"),
                        model=board_name,
                        serial_number=_read_text(dmi / "board_serial"),
                        hardware_revision=_read_text(dmi / "board_version"),
                        hardware_class="motherboard",
                        bus_type="System",
                        instance_id="DMI:BASEBOARD",
                        endpoint_id=self.endpoint_id,
                        monitoring_source="linux_sysfs_dmi",
                        first_observed=now,
                        last_observed=now,
                    )
                )
            bios_ver = _read_text(dmi / "bios_version")
            if bios_ver:
                result.host_info["bios_version"] = bios_ver
                devices.append(
                    DeviceRecord(
                        name=f"BIOS/UEFI {bios_ver}",
                        manufacturer=_read_text(dmi / "bios_vendor"),
                        firmware_version=bios_ver,
                        hardware_class="bios_uefi",
                        bus_type="Firmware",
                        instance_id=f"DMI:BIOS:{bios_ver}",
                        endpoint_id=self.endpoint_id,
                        monitoring_source="linux_sysfs_dmi",
                        first_observed=now,
                        last_observed=now,
                    )
                )
        else:
            result.unavailable_sources["linux_sysfs_dmi"] = "DMI sysfs directory not accessible"

        # USB devices from /sys/bus/usb/devices
        usb_dir = self.sys_root / "bus" / "usb" / "devices"
        if usb_dir.exists():
            result.active_sources.append("linux_sysfs_usb")
            for entry in sorted(usb_dir.iterdir()):
                vid = _read_text(entry / "idVendor")
                pid = _read_text(entry / "idProduct")
                if not vid or not pid:
                    continue
                product = _read_text(entry / "product") or f"USB Device {vid}:{pid}"
                dev_class = _read_text(entry / "bDeviceClass") or ""
                hw_cls = "usb_hub" if dev_class == "09" else "usb_unknown"
                devices.append(
                    DeviceRecord(
                        name=product,
                        manufacturer=_read_text(entry / "manufacturer"),
                        vendor_id=vid.upper(),
                        product_id=pid.upper(),
                        serial_number=_read_text(entry / "serial"),
                        hardware_revision=_read_text(entry / "bcdDevice"),
                        hardware_class=hw_cls,
                        bus_type="USB",
                        port_info=entry.name,
                        os_path=str(entry),
                        instance_id=f"USB\\VID_{vid.upper()}&PID_{pid.upper()}\\{entry.name}",
                        endpoint_id=self.endpoint_id,
                        monitoring_source="linux_sysfs_usb",
                        first_observed=now,
                        last_observed=now,
                    )
                )
        else:
            result.unavailable_sources["linux_sysfs_usb"] = "USB sysfs directory not accessible"

        # TPM
        tpm_dir = self.sys_root / "class" / "tpm"
        if tpm_dir.exists() and any(tpm_dir.iterdir()):
            result.active_sources.append("linux_tpm")
            tpm0 = sorted(tpm_dir.iterdir())[0]
            devices.append(
                DeviceRecord(
                    name=f"TPM Device ({tpm0.name})",
                    firmware_version=_read_text(tpm0 / "tpm_version_major"),
                    hardware_class="tpm",
                    bus_type="LPC/SPI",
                    os_path=str(tpm0),
                    instance_id=f"TPM:{tpm0.name}",
                    endpoint_id=self.endpoint_id,
                    monitoring_source="linux_sysfs_tpm",
                    first_observed=now,
                    last_observed=now,
                )
            )
        else:
            result.unavailable_sources["linux_tpm"] = "No TPM device exposed in sysfs"

        # ARP table
        arp_file = self.proc_root / "net" / "arp"
        arp_text = _read_text(arp_file)
        if arp_text:
            result.active_sources.append("linux_proc_arp")
            result.network_neighbors = parse_proc_arp(arp_text)
        else:
            result.unavailable_sources["linux_proc_arp"] = "/proc/net/arp unavailable"

        result.devices = devices
        return result
