"""RC12 sanitized real-world Windows 10 USB event sequence replay tests (explicitly isolated/synthetic test harness)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.windows.device_listener import (
    DBT_DEVICEARRIVAL,
    DBT_DEVICEREMOVECOMPLETE,
    DBT_DEVNODES_CHANGED,
    translate_wm_devicechange,
)
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.device_cache import DeviceCache
from cybershield.hardware.identity import canonical_device_path_stem, is_reliable_usb_serial
from cybershield.models.schemas import DeviceRecord
from cybershield.services.agent import MonitoringAgent

# Sanitized real Windows 10 sequence shapes observed on DESKTOP-ARR0LSB (serial redacted!)
USB_PARENT = r"\\?\USB#VID_346D&PID_5678#SYNTHSER1000000001#{a5dcbf10-6530-11d2-901f-00c04fb951ed}"
USBSTOR_CHILD = r"\\?\USBSTOR#Disk&Ven_VendorCo&Prod_ProductCode&Rev_2.00#SYNTHSER1000000001&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
USBSTOR_WMI = r"USBSTOR\DISK&VEN_VENDORCO&PROD_PRODUCTCODE&REV_2.00\SYNTHSER1000000001&0"
HID_NOISE = r"\\?\HID#VID_3554&PID_FC03&MI_01&Col02#8&955c20f&0&0001#{4d1e55b2-f16f-11cf-88cb-001111000030}"

USB_PARENT_2 = r"\\?\USB#VID_346D&PID_5678#SYNTHSER2000000002#{a5dcbf10-6530-11d2-901f-00c04fb951ed}"
USBSTOR_CHILD_2 = r"\\?\USBSTOR#Disk&Ven_VendorCo&Prod_ProductCode&Rev_2.00#SYNTHSER2000000002&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"


class _EmptyCollector(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def _mk_replay_agent(tmp_path: Path, name: str, *, target: int = 1):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="RC12-REPLAY", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"2" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("RC12-REPLAY"), enable_native_listener=False)
    wiz = AcceptanceWizardController(cfg.data_path / "acceptance_progress.json", target_cycles=target, endpoint_id="RC12-REPLAY")
    agent.attach_acceptance_controller(wiz)
    wiz.start_session("USB flash drive", 0, target_cycles=target, mode="physical")
    agent._enable_native_listener = True
    agent._listener_generation = 1
    agent._listener_instance_token = "tok-rc12-replay"
    agent._native_listener = SimpleNamespace(status="running")
    cb = agent._make_listener_callback(1, "tok-rc12-replay")
    agent.dispatcher.start()
    return cfg, db, agent, wiz, cb


def _drain(agent: MonitoringAgent) -> None:
    deadline = time.monotonic() + 5.0
    while (agent.dispatcher.depth > 0 or agent.pipeline.metrics()["queue_depth"] > 0) and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.18)


def test_real_rc11_failure_sequence_replay_passes_cleanly(tmp_path: Path):
    """Exact sanitized RC11 sequence: USB# arrive -> USBSTOR# arrive -> VOLUME arrive -> DEVNODES -> USBSTOR# remove -> USB# remove -> VOLUME remove."""
    cfg, db, agent, wiz, cb = _mk_replay_agent(tmp_path, "real_seq", target=1)
    try:
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD))
        vol_in = translate_wm_devicechange(DBT_DEVICEARRIVAL, broadcast_type="volume", drive_letters=["E:"])
        assert vol_in is not None and vol_in.details["volume_event"] is True
        cb(vol_in)
        cb(translate_wm_devicechange(DBT_DEVNODES_CHANGED))
        _drain(agent)

        assert wiz.awaiting_action == "remove"
        assert wiz.last_rejection_reason is None
        assert wiz.last_detected_device_name == "VendorCo ProductCode"
        assert wiz.last_observed_category == "USB flash drive"
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1

        # Exact Windows 10 unplug order: child USBSTOR removed 80 ms BEFORE parent USB
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_CHILD))
        time.sleep(0.08)
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT))
        vol_out = translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, broadcast_type="volume", drive_letters=["E:"])
        cb(vol_out)
        _drain(agent)

        rec = wiz.records["USB flash drive"]
        assert rec.cycles_completed == 1, wiz.status_snapshot()
        assert rec.status == "PHYSICAL_PASS"
        assert wiz.last_rejection_reason is None
        assert wiz.last_connection_status == "disconnected"
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM event_session_links WHERE test_run_uuid = ? AND cycle_uuid IS NOT NULL", (rec.test_run_uuid,)) == 2
        assert db.verify_event_chain()[0] is True
        assert agent.pipeline.verify_enrichment_chain()[0] is True

        # Untyped empty broadcast is dropped safely by translator
        assert translate_wm_devicechange(DBT_DEVICEARRIVAL, None, broadcast_type="unknown") is None

        # Persistence round-trip preserves classification, friendly name, accepted/rejected & path
        wiz2 = AcceptanceWizardController(cfg.data_path / "acceptance_progress.json", endpoint_id="RC12-REPLAY")
        assert wiz2.last_detected_device_name == "VendorCo ProductCode"
        assert wiz2.last_observed_category == "USB flash drive"
        assert wiz2.classification_status == "CLASSIFICATION_RESOLVED"
        assert wiz2.last_classification_source is not None
        assert wiz2.last_accepted_event is not None
    finally:
        agent.stop()
        db.close()


def test_child_first_parent_first_removal_duplicates_and_hid_noise(tmp_path: Path):
    """Covers child-first arrival, parent-first removal, duplicate bursts, rapid reconnect (2/2), and HID peripheral noise."""
    _cfg, db, agent, wiz, cb = _mk_replay_agent(tmp_path, "variants", target=2)
    try:
        # Cycle 1: Child USBSTOR first -> parent USB -> duplicate USBSTOR -> HID noise -> PARENT removed FIRST -> child removed
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, HID_NOISE))
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, HID_NOISE))
        _drain(agent)
        assert wiz.awaiting_action == "remove"
        assert wiz.last_rejection_reason is None

        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT))
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_CHILD))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 1
        assert wiz.awaiting_action == "insert"

        # Cycle 2 (rapid reconnect): Parent first -> child -> child removed -> parent removed
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD))
        _drain(agent)
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_CHILD))
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 2
        assert wiz.records["USB flash drive"].status == "PHYSICAL_PASS"
        assert db.verify_event_chain()[0] is True
    finally:
        agent.stop()
        db.close()


def test_retry_failed_cycle_preserves_evidence_and_two_distinct_usb_stay_separate(tmp_path: Path):
    """Rejected mismatch never poisons cycle_events, Retry Failed Cycle preserves counts, and two distinct serials stay separate."""
    _cfg, db, agent, wiz, cb = _mk_replay_agent(tmp_path, "retry_two", target=2)
    try:
        # Cycle 1 succeeds cleanly
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD))
        _drain(agent)
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_CHILD))
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 1

        # Simulate mismatched removal against an open arrival directly -> rejected into rejected_events (NOT cycle_events!)
        cyc_before = len(wiz.cycle_events)
        wiz.record_observation(
            "arrival", event_uuid="arr-inc", source="windows_wm_devicechange",
            category="USB flash drive", device_uuid="d1", device_key="K1",
            session_uuid="S-INC", listener_verified=True, is_physical=True, persisted=True, db=db,
        )
        r_bad = wiz.record_observation(
            "removal", event_uuid="rem-mismatch", source="windows_wm_devicechange",
            category="USB flash drive", device_uuid="d2", device_key="K2",
            session_uuid="S-OTHER", listener_verified=True, is_physical=True, persisted=True, session_closed=True, db=db,
        )
        assert r_bad["accepted"] is False and r_bad["reason"] == "DEVICE_MISMATCH"
        assert len(wiz.cycle_events) == cyc_before + 1  # rejected removal NOT leaked into cycle_events!
        assert len(wiz.rejected_events) == 1
        assert wiz.failed_cycles == 1
        assert wiz.operator_instruction() == "CYCLE INCOMPLETE — RETRY REQUIRED"

        # Retry Failed Cycle preserves completed=1 and failed_cycles=1, re-arms insert cleanly
        wiz.restart_failed_cycle()
        assert wiz.awaiting_action == "insert"
        assert wiz.records["USB flash drive"].cycles_completed == 1
        assert wiz.failed_cycles == 1

        # Second distinct USB device (different serial) completes cycle 2/2 cleanly!
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USB_PARENT_2))
        cb(translate_wm_devicechange(DBT_DEVICEARRIVAL, USBSTOR_CHILD_2))
        _drain(agent)
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USBSTOR_CHILD_2))
        cb(translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, USB_PARENT_2))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 2
        # Strict integrity preserved: identity_errors=1 from the injected mismatch prevents false PHYSICAL_PASS!
        assert wiz.records["USB flash drive"].identity_errors == 1
        assert wiz.records["USB flash drive"].status == "FAILED"
        assert wiz.failed_cycles == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 2
    finally:
        agent.stop()
        db.close()


def test_device_cache_stem_matching_and_serial_reliability_guard():
    cache = DeviceCache()
    cache.put(DeviceRecord(
        device_uuid="u1", endpoint_id="EP", name="VendorCo ProductCode USB Device",
        hardware_class="usb_storage", serial_number="SYNTHSER1000000001&0",
        instance_id=USBSTOR_WMI, bus_type="USB",
    ))
    assert canonical_device_path_stem(USBSTOR_CHILD) == canonical_device_path_stem(USBSTOR_WMI)
    assert cache.get_by_instance(USBSTOR_CHILD) is not None
    assert cache.get_by_serial("SYNTHSER1000000001") is not None
    assert is_reliable_usb_serial("SYNTHSER1000000001") is True
    assert is_reliable_usb_serial("6&1d7e6c28&0&3") is False
    assert is_reliable_usb_serial("0000") is False


def test_rc12_responsive_acceptance_dialog_widgets(tmp_path: Path):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from cybershield.gui.main_window import MainWindow
    from cybershield.security.audit import AuditLogger

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(data_dir=str(tmp_path / "gui12"), endpoint_name="RC12-GUI", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"g" * 32)
    audit = AuditLogger(db, hmac_key=b"g" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("RC12-GUI"), enable_native_listener=False)
    win = MainWindow(cfg, db, agent, audit, auto_scan=False)
    try:
        wiz = AcceptanceWizardController(cfg.data_path / "acceptance_progress.json", target_cycles=20, endpoint_id="RC12-GUI")
        wiz.start_session("USB flash drive", 0, target_cycles=20, mode="physical")
        assert wiz.operator_instruction() == "INSERT USB DEVICE"
        wiz.last_rejection_reason = "CATEGORY_UNKNOWN"
        wiz.records["USB flash drive"].status = "INCOMPLETE"
        assert wiz.operator_instruction() == "CYCLE INCOMPLETE — RETRY REQUIRED"
        wiz.restart_failed_cycle()
        assert wiz.operator_instruction() == "INSERT USB DEVICE"
        assert wiz.failed_cycles == 1
        app.processEvents()
    finally:
        win.close()
        agent.stop()
        db.close()
