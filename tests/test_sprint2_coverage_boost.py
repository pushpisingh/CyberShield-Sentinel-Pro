"""High-value tests covering Windows mocked CIM, network inventory, anomaly engine, RBAC, agent, and GUI flows."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.collectors.windows.collector import WindowsHardwareCollector
from cybershield.core.config import AppConfig
from cybershield.core.time_utils import format_local, utc_now_iso
from cybershield.database.connection import Database
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.filters import list_bluetooth_devices, list_internal_components, list_usb_devices
from cybershield.hardware.topology import build_topology_tree
from cybershield.intelligence.anomaly_engine import AnomalyEngine
from cybershield.network.inventory import NetworkInventoryEngine
from cybershield.models.schemas import NetworkAssetRecord
from cybershield.security.permissions import AdminContext
from cybershield.security.validation import sanitize_identifier, validate_ip_or_empty, validate_mac
from cybershield.services.agent import MonitoringAgent
from cybershield.services.linux_service import render_systemd_unit, write_systemd_unit
from cybershield.services.windows_service import service_management_commands


def test_windows_collector_with_mocked_cim_json():
    fake_payload = {
        "cs": {"Manufacturer": "LENOVO", "Model": "20351", "Name": "MOCK-PC"},
        "bb": {"Manufacturer": "LENOVO", "Product": "Lancer 5A2", "SerialNumber": "MB123", "Version": "1.0"},
        "bios": {"Manufacturer": "LENOVO", "SMBIOSBIOSVersion": "9ACN32WW", "SerialNumber": "BIOS1", "ReleaseDate": "2015"},
        "cpu": [{"Name": "Intel Core i3-4030U", "Manufacturer": "GenuineIntel", "ProcessorId": "BFEBFBFF", "NumberOfCores": 2, "NumberOfLogicalProcessors": 4, "MaxClockSpeed": 1900}],
        "ram": [{"Manufacturer": "Samsung", "PartNumber": "M471B1G", "SerialNumber": "RAM1", "Capacity": 8589934592, "Speed": 1600, "DeviceLocator": "DIMM0"}],
        "gpu": [{"Name": "Intel HD 4400", "AdapterCompatibility": "Intel", "DriverVersion": "20.19", "PNPDeviceID": "PCI\\VEN_8086&DEV_0A16&REV_0B\\3&1"}],
        "disk": [{"Model": "WDC WD10JPCX", "Manufacturer": "WD", "SerialNumber": "WD-123", "InterfaceType": "IDE", "MediaType": "Fixed hard disk media", "Size": 1000204886016, "FirmwareRevision": "01.01", "PNPDeviceID": "SCSI\\DISK1", "DeviceID": "\\\\.\\PHYSICALDRIVE0"}],
        "net": [{"Name": "Realtek GbE", "Manufacturer": "Realtek", "MACAddress": "54-E1-AD-11-22-33", "PNPDeviceID": "PCI\\VEN_10EC&DEV_8168\\4&1", "PhysicalAdapter": True, "NetEnabled": True, "Speed": 1000000000}],
        "enclosure": [{"Manufacturer": "LENOVO", "SerialNumber": "ENC1", "SecurityStatus": 3, "ChassisTypes": [10], "SMBIOSAssetTag": "TAG1"}],
        "pnp": [
            {"Name": "USB Composite Device", "Manufacturer": "Generic", "DeviceID": "USB\\VID_046D&PID_C52B\\123", "PNPClass": "USB", "Status": "OK"},
            {"Name": "HID Keyboard Device", "Manufacturer": "Generic", "DeviceID": "USB\\VID_046D&PID_C52B&MI_00\\124", "PNPClass": "Keyboard", "Status": "OK"},
            {"Name": "USB Root Hub", "Manufacturer": "Generic", "DeviceID": "USB\\ROOT_HUB20\\1", "PNPClass": "USB", "Status": "OK"},
            {"Name": "USB Ethernet Adapter", "Manufacturer": "ASIX", "DeviceID": "USB\\VID_0B95&PID_1790\\1", "PNPClass": "Net", "Status": "OK"},
        ],
        "neighbors": [{"IPAddress": "192.168.1.1", "LinkLayerAddress": "14-CC-20-AA-BB-CC", "State": "Reachable", "InterfaceAlias": "Ethernet"}],
        "secure_boot": "True",
        "tpm": {"present": True, "enabled": True, "activated": True, "spec": "2.0", "manufacturer_id": "INTC"},
    }
    col = WindowsHardwareCollector(endpoint_id="MOCK-PC")
    with patch.object(col, "_query_primary", return_value=fake_payload):
        res = col.collect(force_static=True)
    classes = {d.hardware_class for d in res.devices}
    assert {"motherboard", "bios_uefi", "processor", "ram", "graphics", "storage", "network_controller", "usb_composite", "usb_keyboard", "usb_hub", "usb_network", "tpm", "secure_boot", "chassis_intrusion"}.issubset(classes)
    assert len(res.network_neighbors) >= 1
    assert "secure_boot" in res.active_sources and "tpm" in res.active_sources


def test_network_inventory_anomaly_rbac_services_and_filters(tmp_path: Path):
    db = Database(tmp_path / "cov.db", hmac_key=b"c" * 32)
    net = NetworkInventoryEngine(db)
    n1 = NetworkAssetRecord(ip_address="192.168.1.1", mac_address="14:CC:20:01:02:03", observation_source="arp")
    assert net.record_observations([n1]) == 1
    assert net.record_observations([n1]) == 1  # upsert updates existing
    assert len(net.list_assets()) == 1

    # Seed enough events to trigger AnomalyEngine sufficient_evidence=True
    for i in range(20):
        ev_type = "MONITORING_GAP" if i < 4 else ("ROUTER_CONFIGURATION_CHANGED" if i < 8 else "DEVICE_OBSERVED")
        db.append_event(f"a-{i}", ev_type, "ep1", f"obs {i}", timestamp=utc_now_iso())
    anom = AnomalyEngine(db).analyze(window_days=30)
    assert anom["sufficient_evidence"] is True
    assert len(anom["findings"]) >= 2

    # Filters & topology
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('ep1', 'ep1', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, bus_type, first_observed, last_observed) VALUES ('u1', 'ep1', 'USB Stick', 'usb_storage', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, bus_type, first_observed, last_observed) VALUES ('b1', 'ep1', 'BT Mouse', 'bluetooth_peripheral', 'Bluetooth', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    assert len(list_usb_devices(db, "ep1")) == 1
    assert len(list_bluetooth_devices(db, "ep1")) == 1
    assert isinstance(list_internal_components(db, "ep1"), list)
    tree = build_topology_tree([dict(r) for r in db.fetch_all("SELECT * FROM hardware_devices")])
    assert len(tree["children"]) == 2

    # Permissions & validation & time utils
    assert AdminContext(role="viewer").can("view_dashboard")
    assert not AdminContext(role="viewer").can("approve_baselines")
    assert AdminContext(role="admin").can("approve_baselines")
    assert sanitize_identifier("a/b;c") == "a_b_c"
    assert validate_ip_or_empty("192.168.1.1") == "192.168.1.1"
    assert validate_ip_or_empty("bad-ip") is None
    assert validate_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert format_local(utc_now_iso(), "UTC").endswith(":") is False

    # Linux systemd & Windows service helpers
    unit = render_systemd_unit(service_user="csagent")
    assert "User=csagent" in unit
    assert write_systemd_unit(tmp_path / "cs.service").exists()
    assert "install" in service_management_commands()

    # MonitoringAgent native notification dispatch
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="ep1")
    agent = MonitoringAgent(cfg, db, enable_native_listener=False)
    agent._handle_native_notification(RawDeviceNotification(action="suspend"))
    agent._handle_native_notification(RawDeviceNotification(action="resume"))
    agent._handle_native_notification(RawDeviceNotification(action="arrival", device_name="New USB", bus_type="USB"))
    agent._handle_native_notification(RawDeviceNotification(action="collector_error", details={"error": "boom"}))
    db.close()
