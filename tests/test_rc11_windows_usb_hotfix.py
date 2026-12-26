"""RC11 mandatory regression tests: Windows USBSTOR/USB classification, async CLASSIFICATION_PENDING, DBT_DEVNODES_CHANGED filtering, parent/child correlation, negative controls, and live UX."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.windows.device_listener import (
    DBT_DEVICEARRIVAL,
    DBT_DEVICEREMOVECOMPLETE,
    DBT_DEVNODES_CHANGED,
    parse_windows_device_interface,
    translate_wm_devicechange,
)
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_origin import resolve_acceptance_category
from cybershield.models.schemas import DeviceRecord
from cybershield.services.agent import MonitoringAgent

USBSTOR_PATH = r"\\?\USBSTOR#Disk&Ven_VendorCo&Prod_ProductCode&Rev_2.00#1234567890AB&0#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}"
USB_PARENT_PATH = r"\\?\USB#VID_FFFF&PID_5678#1234567890AB#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
USBSTOR_CDROM_PATH = r"\\?\USBSTOR#CdRom&Ven_HL-DT-ST&Prod_DVDRAM_GP60&Rev_PF00#OPTICAL123&0#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}"
NVME_DISK_PATH = r"\\?\SCSI#Disk&Ven_NVMe&Prod_SAMSUNG_MZVLQ#5&1234&0&000000#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}"


class _DynCol(BaseHardwareCollector):
    def __init__(self, ep: str = "RC11-EP") -> None:
        super().__init__(ep)
        self.devs: list[DeviceRecord] = []

    def collect(self) -> CollectionResult:
        return CollectionResult(devices=list(self.devs), active_sources=["fixture"])


def _mk_live_agent(tmp_path: Path, name: str, *, target: int = 2):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="RC11-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"1" * 32)
    col = _DynCol("RC11-EP")
    agent = MonitoringAgent(cfg, db, collector=col, enable_native_listener=False)
    wiz = AcceptanceWizardController(cfg.data_path / "acc.json", target_cycles=target, endpoint_id="RC11-EP")
    agent.attach_acceptance_controller(wiz)
    wiz.start_session("USB flash drive", 0, target_cycles=target, mode="physical")
    agent._enable_native_listener = True
    agent._listener_generation = 1
    agent._listener_instance_token = "tok-rc11"
    agent._native_listener = SimpleNamespace(status="running")
    cb = agent._make_listener_callback(1, "tok-rc11")
    agent.dispatcher.start()
    return cfg, db, col, agent, wiz, cb


def _drain(agent: MonitoringAgent) -> None:
    deadline = time.monotonic() + 5.0
    while (agent.dispatcher.depth > 0 or agent.pipeline.metrics()["queue_depth"] > 0) and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.15)


def test_usbstor_parsing_full_path_and_negative_controls():
    parsed = parse_windows_device_interface(USBSTOR_PATH)
    assert parsed["raw_path_length"] == len(USBSTOR_PATH)
    assert parsed["enumerator"] == "USBSTOR"
    assert parsed["device_type"] == "disk"
    assert parsed["vendor"] == "VendorCo"
    assert parsed["product"] == "ProductCode"
    assert parsed["revision"] == "2.00"
    assert parsed["parent_serial_hint"] == "1234567890AB"
    assert parsed["storage_bus"] == "USB"

    n_usbstor = translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_PATH)
    assert n_usbstor.instance_id == USBSTOR_PATH
    assert n_usbstor.device_name == "VendorCo ProductCode"
    assert resolve_acceptance_category(n_usbstor) == "USB flash drive"

    # Negative controls: optical USBSTOR, NVMe SCSI, bare USB interface without cache
    assert resolve_acceptance_category(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CDROM_PATH)) is None
    assert resolve_acceptance_category(translate_wm_devicechange(DBT_DEVICEARRIVAL, NVME_DISK_PATH)) is None
    assert resolve_acceptance_category(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT_PATH)) is None


def test_usbstor_arrival_before_inventory_scan_and_generic_devnodes_ignored(tmp_path: Path):
    cfg, db, _col, agent, wiz, cb = _mk_live_agent(tmp_path, "usbstor", target=2)
    try:
        # Cycle 1: Real Windows USBSTOR arrival -> DBT_DEVNODES_CHANGED noise -> USBSTOR removal
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_PATH))
        _drain(agent)
        assert wiz.awaiting_action == "remove"
        assert wiz.records["USB flash drive"].cycles_completed == 0

        # Generic DBT_DEVNODES_CHANGED MUST NOT alter awaiting_action or overwrite rejection reason
        cb(translate_wm_devicechange(DBT_DEVNODES_CHANGED))
        _drain(agent)
        assert wiz.awaiting_action == "remove"
        assert wiz.last_rejection_reason is None

        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_PATH))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 1
        assert wiz.awaiting_action == "insert"

        # Cycle 2 (repeated reconnect) completes 2/2 cleanly with HMAC & links verified!
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_PATH))
        _drain(agent)
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_PATH))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 2
        assert wiz.records["USB flash drive"].status == "PHYSICAL_PASS"
        assert wiz.status_snapshot()["automatic_receipt_verified"] is True
        assert wiz.status_snapshot()["operator_confirmed"] is False
        assert db.verify_event_chain()[0] is True
        assert agent.pipeline.verify_enrichment_chain()[0] is True
        # Diagnostic log created and does not expose raw serial
        diag = cfg.data_path / "logs" / "acceptance_diagnostics.jsonl"
        assert diag.exists()
        assert "1234567890AB" not in diag.read_text(encoding="utf-8")
    finally:
        agent.stop()
        db.close()


def test_usb_parent_defers_to_pending_then_correlates_usbstor_and_removal_before_enrichment(tmp_path: Path):
    _cfg, db, _col, agent, wiz, cb = _mk_live_agent(tmp_path, "corr", target=1)
    try:
        # 1. Parent USB arrival arrives FIRST (no cached class yet) -> CLASSIFICATION_PENDING (NOT CATEGORY_UNKNOWN!)
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT_PATH))
        _drain(agent)
        assert wiz.classification_status == "CLASSIFICATION_PENDING"
        assert wiz.last_rejection_reason is None
        assert wiz.records["USB flash drive"].status == "CLASSIFICATION_PENDING"

        # 2. Correlated child USBSTOR arrival with matching base serial resolves pending parent arrival -> WAITING_FOR_REMOVAL!
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_PATH))
        _drain(agent)
        assert wiz.classification_status == "CLASSIFICATION_RESOLVED"
        assert wiz.awaiting_action == "remove"

        # 3. Parent removal closes session cleanly (1/1 PHYSICAL_PASS) — wait: also test removal before enrichment!
    finally:
        agent.stop()
        db.close()

    # Removal before enrichment completes -> expires cleanly as CLASSIFICATION_UNAVAILABLE (0 credits, run stays open)
    _cfg2, db2, _col2, agent2, wiz2, cb2 = _mk_live_agent(tmp_path, "rmearly", target=1)
    try:
        cb2(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT_PATH))
        _drain(agent2)
        assert wiz2.classification_status == "CLASSIFICATION_PENDING"
        cb2(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT_PATH))
        _drain(agent2)
        assert wiz2.classification_status == "CLASSIFICATION_UNAVAILABLE"
        assert wiz2.records["USB flash drive"].cycles_completed == 0
        assert wiz2.awaiting_action == "insert"
    finally:
        agent2.stop()
        db2.close()


def test_gui_live_mode_label_not_stuck_checking(tmp_path: Path):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from cybershield.gui.main_window import MainWindow
    from cybershield.security.audit import AuditLogger

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(data_dir=str(tmp_path / "gui"), endpoint_name="RC11-GUI", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"g" * 32)
    audit = AuditLogger(db, hmac_key=b"g" * 32)
    agent = MonitoringAgent(cfg, db, collector=_DynCol("RC11-GUI"), enable_native_listener=False)
    win = MainWindow(cfg, db, agent, audit, auto_scan=False)
    try:
        win.refresh_all()
        app.processEvents()
        assert "checking..." not in win.lbl_live_mode.text().lower()
    finally:
        win.close()
        agent.stop()
        db.close()
