"""RC15 regression tests: disconnect reconciliation when TPM/Secure Boot absent, sibling legacy row disconnect, and USB/Approvals UI filters."""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.windows.device_listener import DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, translate_wm_devicechange
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.inventory import HardwareInventoryEngine
from cybershield.models.schemas import DeviceRecord
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def test_absent_usb_disconnects_even_when_tpm_and_secure_boot_unavailable(tmp_path: Path):
    db = Database(tmp_path / "rc15_inv.db", hmac_key=b"5" * 32)
    try:
        eng = HardwareInventoryEngine(db, endpoint_id="RC15-EP")
        usb = DeviceRecord(name="Flash Drive", hardware_class="usb_storage", bus_type="USB", vendor_id="346D", product_id="5678", serial_number="REALSER9999", instance_id=r"USB\VID_346D&PID_5678\REALSER9999")
        tpm = DeviceRecord(name="TPM", hardware_class="tpm", instance_id="TPM:0")
        sb = DeviceRecord(name="Secure Boot", hardware_class="secure_boot", instance_id="UEFI:SECUREBOOT")

        eng.reconcile(CollectionResult(devices=[usb, tpm, sb], active_sources=["windows_wmi_com"]), is_initial_scan=True)
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices WHERE connected=1") == 3

        # Simulate Windows laptop WITHOUT TPM / Secure Boot, and USB flash drive physically unplugged!
        ev2 = eng.reconcile(CollectionResult(
            devices=[tpm, sb],
            active_sources=["windows_wmi_com"],
            unavailable_sources={"tpm": "No TPM", "secure_boot": "Legacy BIOS"},
        ))
        assert any(e.event_type == "DEVICE_DISCONNECTED" for e in ev2)
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE serial_number='REALSER9999'") == 0
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE hardware_class='tpm'") == 1
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE hardware_class='secure_boot'") == 1

        # If a REAL PnP collector fails (`windows_wmi_com`), remaining devices MUST stay connected (no false disconnect!)
        eng.reconcile(CollectionResult(devices=[usb, tpm, sb], active_sources=["windows_wmi_com"]))
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE serial_number='REALSER9999'") == 1
        ev3 = eng.reconcile(CollectionResult(
            devices=[tpm, sb],
            unavailable_sources={"windows_wmi_com": "WMI timeout"},
        ))
        assert not any(e.event_type == "DEVICE_DISCONNECTED" for e in ev3)
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE serial_number='REALSER9999'") == 1
    finally:
        db.close()


def test_native_unplug_also_closes_legacy_wmi_sibling_rows(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "rc15_sib"), endpoint_name="RC15-SIB", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"5" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("RC15-SIB"), enable_native_listener=False)
    try:
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES (?, ?, '2026-01-01T00:00:00Z')", ("RC15-SIB", "RC15-SIB"))
        # Pre-seed legacy WMI rows marked connected=1 (exact real-world state!)
        ser = "SYNTHSIB12345678"
        db.execute(
            "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, vendor_id, product_id, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) "
            "VALUES ('wmi-usb', 'RC15-SIB', 'USB Mass Storage Device', '346D', '5678', ?, 'usb_unknown', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)",
            (rf"USB\VID_346D&PID_5678\{ser}",),
        )
        db.execute(
            "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, serial_number, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) "
            "VALUES ('wmi-disk', 'RC15-SIB', 'VendorCo ProductCode USB Device', ?, ?, 'usb_storage', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)",
            (f"{ser}&0", rf"USBSTOR\DISK&VEN_VENDORCO&PROD_PRODUCTCODE&REV_2.00\{ser}&0"),
        )
        raw_usb = rf"\\?\USB#VID_346D&PID_5678#{ser}#{{a5dcbf10-6530-11d2-901f-00c04fb951ed}}"
        agent.dispatcher.start()
        agent._handle_native_notification(translate_wm_devicechange(DBT_DEVICEARRIVAL, raw_usb))
        agent._handle_native_notification(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, raw_usb))
        deadline = time.monotonic() + 3.0
        while agent.pipeline.metrics()["queue_depth"] > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE device_uuid='wmi-usb'") == 0
        assert db.fetch_scalar("SELECT connected FROM hardware_devices WHERE device_uuid='wmi-disk'") == 0
    finally:
        agent.stop()
        db.close()


def test_usb_security_hides_disconnected_ghost_and_approvals_hides_duplicates(tmp_path: Path):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from cybershield.gui.main_window import MainWindow
    from cybershield.security.audit import AuditLogger

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(data_dir=str(tmp_path / "rc15_ui"), endpoint_name="RC15-UI", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"5" * 32)
    audit = AuditLogger(db, hmac_key=b"5" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("RC15-UI"), enable_native_listener=False)
    try:
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES (?, ?, '2026-01-01T00:00:00Z')", ("RC15-UI", "RC15-UI"))
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, vendor_id, product_id, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) VALUES ('u-live', 'RC15-UI', 'USB Composite Device', '3554', 'FC03', 'USB\\VID_3554&PID_FC03\\6&1&0&3', 'usb_composite', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, vendor_id, product_id, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) VALUES ('u-dup', 'RC15-UI', 'USB Device (3554:FC03)', '3554', 'FC03', '\\\\?\\USB#VID_3554&PID_FC03#6&1&0&3#{a5dcbf10-6530-11d2-901f-00c04fb951ed}', 'usb_device', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, vendor_id, product_id, instance_id, hardware_class, bus_type, first_observed, last_observed, connected) VALUES ('u-ghost', 'RC15-UI', 'USB Device (0000:0002)', '0000', '0002', '\\\\?\\USB#VID_0000&PID_0002#6&1&0&3#{a5dcbf10-6530-11d2-901f-00c04fb951ed}', 'usb_device', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")

        win = MainWindow(cfg, db, agent, audit, auto_scan=False)
        try:
            win._refresh_usb()
            win._refresh_approvals()
            app.processEvents()
            assert win.tbl_usb.rowCount() == 1  # only u-live (hides u-dup & disconnected u-ghost!)
            assert win.tbl_approvals.rowCount() == 2  # u-live + u-ghost (hides u-dup!)
            assert win.tbl_usb.columnWidth(4) >= 120  # Serial header not squeezed to 'eria'
        finally:
            win.close()
    finally:
        agent.stop()
        db.close()
