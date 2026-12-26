"""Abstract read-only collector contract and safe psutil baseline fallback."""

from __future__ import annotations

import platform
from dataclasses import dataclass, field
from typing import Any

import psutil

from cybershield.core.time_utils import utc_now_iso
from cybershield.models.schemas import DeviceRecord, NetworkAssetRecord


@dataclass
class CollectionResult:
    devices: list[DeviceRecord] = field(default_factory=list)
    network_neighbors: list[NetworkAssetRecord] = field(default_factory=list)
    host_info: dict[str, Any] = field(default_factory=dict)
    active_sources: list[str] = field(default_factory=list)
    unavailable_sources: dict[str, str] = field(default_factory=dict)
    collected_at: str = field(default_factory=utc_now_iso)


class BaseHardwareCollector:
    """Universal hardware inventory abstraction returning normalized DeviceRecord objects."""

    name: str = "generic_psutil"

    def __init__(self, endpoint_id: str = "local") -> None:
        self.endpoint_id = endpoint_id

    def collect(self) -> CollectionResult:
        """Collect observable hardware using cross-platform psutil calls."""
        now = utc_now_iso()
        devices: list[DeviceRecord] = []
        result = CollectionResult(
            host_info={
                "hostname": platform.node(),
                "os_name": platform.system(),
                "os_version": platform.version(),
                "architecture": platform.machine(),
            },
            active_sources=["psutil"],
            collected_at=now,
        )

        # CPU
        freq = psutil.cpu_freq()
        devices.append(
            DeviceRecord(
                name=platform.processor() or "System Processor",
                hardware_class="processor",
                bus_type="System",
                instance_id="CPU0",
                endpoint_id=self.endpoint_id,
                monitoring_source="psutil",
                first_observed=now,
                last_observed=now,
                metadata={
                    "physical_cores": psutil.cpu_count(logical=False),
                    "logical_cores": psutil.cpu_count(logical=True),
                    "max_freq_mhz": round(freq.max, 1) if freq else None,
                },
            )
        )

        # Battery (if present)
        try:
            batt = psutil.sensors_battery()
            if batt is not None:
                devices.append(
                    DeviceRecord(
                        name="System Battery",
                        hardware_class="battery",
                        bus_type="ACPI",
                        instance_id="BATT0",
                        endpoint_id=self.endpoint_id,
                        monitoring_source="psutil",
                        first_observed=now,
                        last_observed=now,
                        metadata={"percent": batt.percent, "power_plugged": batt.power_plugged},
                    )
                )
        except Exception as exc:
            result.unavailable_collectors = {}  # type: ignore[attr-defined]
            result.unavailable_sources["battery"] = str(exc)

        # Network interfaces
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for iface_name, addr_list in addrs.items():
            mac = None
            ipv4 = None
            for a in addr_list:
                fam = getattr(a.family, "name", str(a.family))
                if fam in ("AF_LINK", "AF_PACKET"):
                    mac = a.address.replace("-", ":").upper()
                elif fam == "AF_INET" and not ipv4:
                    ipv4 = a.address
            st = stats.get(iface_name)
            devices.append(
                DeviceRecord(
                    name=iface_name,
                    hardware_class="network_controller",
                    bus_type="Network",
                    instance_id=f"NETIF:{iface_name}",
                    mac_address=mac if mac and mac != "00:00:00:00:00:00" else None,
                    ip_address=ipv4,
                    endpoint_id=self.endpoint_id,
                    connected=bool(st.isup) if st else True,
                    monitoring_source="psutil",
                    first_observed=now,
                    last_observed=now,
                    metadata={"speed_mbps": st.speed if st else None, "mtu": st.mtu if st else None},
                )
            )

        result.devices = devices
        return result
