"""RC13 tests: physical device counting, ACPI/HID label fixes, stem dedup, and interactive Dashboard/Inventory UI."""

from __future__ import annotations

import os
from pathlib import Path

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.windows.collector import _classify_pnp
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.classification import (
    annotate_devices,
    compute_device_summary,
    friendly_device_name,
    normalize_existing_device_labels,
)
from cybershield.hardware.identity import resolve_canonical_device_uuid
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def test_windows_pnp_classifier_distinguishes_internal_acpi_and_hid():
    assert _classify_pnp({"PNPClass": "Keyboard", "Name": "Standard PS/2 Keyboard", "DeviceID": r"ACPI\IDEA0102\4&16B2C7AB&0"}) == ("internal_keyboard", "ACPI")
    assert _classify_pnp({"PNPClass": "Mouse", "Name": "Synaptics Pointing Device", "DeviceID": r"ACPI\SYN2B37\4&16B2C7AB&0"}) == ("internal_touchpad", "ACPI")
    assert _classify_pnp({"PNPClass": "HIDClass", "Name": "HID-compliant vendor-defined device", "DeviceID": r"HID\VID_3554&PID_FC03&MI_01&Col02\8&955C20F&0&0001"}) == ("hid_interface", "HID")
    assert _classify_pnp({"PNPClass": "Keyboard", "Name": "HID Keyboard Device", "DeviceID": r"HID\VID_3554&PID_FC03&MI_00\8&9DA5A2F&0&0000"}) == ("usb_keyboard", "HID")
    assert _classify_pnp({"PNPClass": "Mouse", "Name": "HID-compliant mouse", "DeviceID": r"HID\VID_3554&PID_FC03&MI_01&COL01\8&955C20F&0&0000"}) == ("usb_mouse", "HID")


def test_physical_usb_counting_collapses_composite_dongle_and_duplicates():
    rows = [
        # 1 wireless dongle with composite parent, raw duplicate, MI interfaces, HID children
        {"device_uuid": "1", "name": "USB Composite Device", "hardware_class": "usb_composite", "bus_type": "USB", "vendor_id": "3554", "product_id": "FC03", "instance_id": r"USB\VID_3554&PID_FC03\6&1D7E6C28&0&3", "connected": 1},
        {"device_uuid": "2", "name": r"\\?\USB#VID_3554&PID_FC03#6&1d7e6c28&0&3#{a5dcbf10-6530-11d2-901f-00c04fb951ed}", "hardware_class": "usb_device", "bus_type": "USB", "vendor_id": "3554", "product_id": "FC03", "instance_id": r"\\?\USB#VID_3554&PID_FC03#6&1d7e6c28&0&3#{a5dcbf10-6530-11d2-901f-00c04fb951ed}", "connected": 1},
        {"device_uuid": "3", "name": "USB Input Device", "hardware_class": "usb_unknown", "bus_type": "USB", "vendor_id": "3554", "product_id": "FC03", "instance_id": r"USB\VID_3554&PID_FC03&MI_00\7&6E8C857&0&0000", "connected": 1},
        {"device_uuid": "4", "name": "HID Keyboard Device", "hardware_class": "usb_keyboard", "bus_type": "HID", "vendor_id": "3554", "product_id": "FC03", "instance_id": r"HID\VID_3554&PID_FC03&MI_00\8&9DA5A2F&0&0000", "connected": 1},
        {"device_uuid": "5", "name": r"\\?\HID#VID_3554&PID_FC03&MI_00#8&9da5a2f&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}\KBD", "hardware_class": "usb_device", "bus_type": "HID", "vendor_id": "3554", "product_id": "FC03", "instance_id": r"\\?\HID#VID_3554&PID_FC03&MI_00#8&9da5a2f&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}", "connected": 1},
        # Built-in ACPI keyboard/touchpad (legacy mislabeled usb_keyboard/usb_mouse!)
        {"device_uuid": "6", "name": "Standard PS/2 Keyboard", "hardware_class": "usb_keyboard", "bus_type": "ACPI", "instance_id": r"ACPI\IDEA0102\4&16B2C7AB&0", "connected": 1},
        {"device_uuid": "7", "name": "Synaptics Pointing Device", "hardware_class": "usb_mouse", "bus_type": "ACPI", "instance_id": r"ACPI\SYN2B37\4&16B2C7AB&0", "connected": 1},
        # Built-in USB root hub & camera
        {"device_uuid": "8", "name": "USB Root Hub (USB 3.0)", "hardware_class": "usb_hub", "bus_type": "USB", "instance_id": r"USB\ROOT_HUB30\4&2B8754FF&0&0", "connected": 1},
        {"device_uuid": "9", "name": "Lenovo EasyCamera", "hardware_class": "usb_camera", "bus_type": "USB", "vendor_id": "5986", "product_id": "014F", "instance_id": r"USB\VID_5986&PID_014F&MI_00\7&2468D07A&0&0000", "connected": 1},
        # 1 real external flash drive parent + USBSTOR disk child
        {"device_uuid": "10", "name": "USB Mass Storage Device", "hardware_class": "usb_unknown", "bus_type": "USB", "vendor_id": "346D", "product_id": "5678", "serial_number": "REALSERNUM12345", "instance_id": r"USB\VID_346D&PID_5678\REALSERNUM12345", "connected": 1},
        {"device_uuid": "11", "name": "VendorCo ProductCode USB Device", "hardware_class": "usb_storage", "bus_type": "USB", "serial_number": "REALSERNUM12345&0", "instance_id": r"USBSTOR\DISK&VEN_VENDORCO&PROD_PRODUCTCODE&REV_2.00\REALSERNUM12345&0", "connected": 1},
    ]
    summ = compute_device_summary(rows)
    assert summ["external_usb_connected"] == 2  # 1 wireless dongle + 1 flash drive (NOT 11!)
    assert summ["internal_usb_connected"] == 2  # root hub + built-in camera
    assert summ["internal_system_connected"] == 2  # ACPI PS/2 keyboard + touchpad
    assert summ["duplicate_paths_connected"] == 2  # both raw \\?\USB# and \\?\HID# match WMI stems
    assert summ["child_interfaces_connected"] == 3  # MI_00 + HID Keyboard + USBSTOR child
    assert friendly_device_name(rows[4]["name"], rows[4]["instance_id"]) == "HID Input Interface (3554:FC03)"


def test_stem_dedup_and_safe_label_normalization(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "rc13"), endpoint_name="RC13-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"3" * 32)
    try:
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES (?, ?, '2026-01-01T00:00:00Z')", ("RC13-EP", "RC13-EP"))
        db.execute(
            "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, vendor_id, product_id, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) "
            "VALUES ('wmi-1', 'RC13-EP', 'USB Composite Device', '3554', 'FC03', ?, 'usb_composite', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)",
            (r"USB\VID_3554&PID_FC03\6&1D7E6C28&0&3",),
        )
        # Raw WM_DEVICECHANGE path MUST match the existing WMI row via canonical stem!
        uid, matched = resolve_canonical_device_uuid(
            db, "RC13-EP",
            instance_id=r"\\?\USB#VID_3554&PID_FC03#6&1d7e6c28&0&3#{a5dcbf10-6530-11d2-901f-00c04fb951ed}",
        )
        assert matched is True and uid == "wmi-1"

        # Distinct port path MUST stay separate!
        uid2, matched2 = resolve_canonical_device_uuid(
            db, "RC13-EP",
            instance_id=r"\\?\USB#VID_3554&PID_FC03#6&1d7e6c28&0&4#{a5dcbf10-6530-11d2-901f-00c04fb951ed}",
        )
        assert matched2 is False and uid2 != "wmi-1"

        # Legacy mislabeled ACPI keyboard/touchpad & raw HID rows are cleaned safely without touching events
        db.execute(
            "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) "
            "VALUES ('kb-1', 'RC13-EP', 'Standard PS/2 Keyboard', 'ACPI\\IDEA0102\\0', 'usb_keyboard', 'ACPI', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)"
        )
        db.execute(
            "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) "
            "VALUES ('hid-1', 'RC13-EP', '\\\\?\\HID#VID_3554&PID_FC03&MI_01&Col02#8&1#{4d1e55b2-f16f-11cf-88cb-001111000030}', '\\\\?\\HID#VID_3554&PID_FC03&MI_01&Col02#8&1#{4d1e55b2-f16f-11cf-88cb-001111000030}', 'usb_device', 'HID', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)"
        )
        changed = normalize_existing_device_labels(db)
        assert changed == 2
        assert db.fetch_scalar("SELECT hardware_class FROM hardware_devices WHERE device_uuid='kb-1'") == "internal_keyboard"
        assert db.fetch_scalar("SELECT hardware_class FROM hardware_devices WHERE device_uuid='hid-1'") == "hid_interface"
        assert not db.fetch_scalar("SELECT name FROM hardware_devices WHERE device_uuid='hid-1'").startswith("\\\\?\\")
    finally:
        db.close()


def test_interactive_dashboard_cards_and_inventory_view_toggle(tmp_path: Path):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from cybershield.gui.main_window import MainWindow
    from cybershield.security.audit import AuditLogger

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(data_dir=str(tmp_path / "ui13"), endpoint_name="RC13-UI", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"u" * 32)
    audit = AuditLogger(db, hmac_key=b"u" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("RC13-UI"), enable_native_listener=False)
    win = MainWindow(cfg, db, agent, audit, auto_scan=False)
    try:
        win.refresh_all()
        app.processEvents()
        # Clickable External USB card switches directly to USB Security page (index 3)
        win.cards["usb"].clicked.emit()
        assert win.nav_list.currentRow() == 3
        # Clickable Physical Hardware card switches directly to Hardware Inventory page (index 2)
        win.cards["total_hw"].clicked.emit()
        assert win.nav_list.currentRow() == 2
        assert win.cmb_hw_view.count() == 2
        assert win.cmb_usb_view.count() == 3
    finally:
        win.close()
        agent.stop()
        db.close()
