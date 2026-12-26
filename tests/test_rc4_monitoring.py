"""Reconstructed independent RC4 monitoring checks (original external file was not present in workspace).

Covers the 2 originally passing checks (canonical identity & unmatched removal) plus F1-F7.
"""

from __future__ import annotations

from pathlib import Path

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.linux.device_listener import translate_udev_event
from cybershield.collectors.windows.device_listener import DBT_DEVICEARRIVAL, translate_wm_devicechange
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import EventOrigin, is_physical_native_origin
from cybershield.models.schemas import DeviceRecord
from cybershield.services.agent import MonitoringAgent


class _DynCol(BaseHardwareCollector):
    def __init__(self, ep: str) -> None:
        super().__init__(ep)
        self.devs: list[DeviceRecord] = []
        self.at: str | None = None

    def collect(self) -> CollectionResult:
        kw = {"devices": list(self.devs), "active_sources": ["stub"]}
        if self.at:
            kw["collected_at"] = self.at
        return CollectionResult(**kw)


class _FakeUdev:
    subsystem = "usb"
    sys_path = "/sys/devices/usb1/1-1"
    properties = {"ID_VENDOR_ID": "0781", "ID_MODEL_ID": "5581"}

    def get(self, key: str):
        return "USB Flash" if key == "ID_MODEL" else None


# Original passing check 1: duplicate identity resolved canonically
def test_indep_01_canonical_identity_no_duplicates(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "d1"), endpoint_name="IND-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"a" * 32)
    col = _DynCol("IND-EP")
    agent = MonitoringAgent(cfg, db, collector=col, enable_native_listener=False)
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#IND1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, source="windows_wm_devicechange", timestamp="2026-12-24T01:00:00Z"))
        col.devs = [DeviceRecord(name="Flash", vendor_id="0781", product_id="5581", serial_number="IND1", instance_id=inst, hardware_class="usb_storage", bus_type="USB", endpoint_id="IND-EP")]
        col.at = "2026-12-24T01:00:05Z"
        agent.run_once()
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, source="windows_wm_devicechange", timestamp="2026-12-24T01:00:10Z"))
        col.devs = []
        col.at = "2026-12-24T01:00:15Z"
        agent.run_once()
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
    finally:
        agent.stop()
        db.close()


# Original passing check 2: unmatched removal rejected
def test_indep_02_unmatched_removal_rejected():
    wiz = AcceptanceWizardController(target_cycles=1)
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="a1", source="windows_wm_devicechange", category="USB flash drive", device_key="D-A", session_uuid="S1", listener_verified=True, persisted=True)
    res = wiz.record_observation("removal", event_uuid="r1", source="windows_wm_devicechange", category="USB flash drive", device_key="D-B", session_uuid="S1", session_closed=True, listener_verified=True, persisted=True)
    assert res["accepted"] is False and res["reason"] == "DEVICE_MISMATCH"


# F1: Windows event translator classified as physical native
def test_indep_f1_windows_wm_devicechange_is_native_physical():
    n = translate_wm_devicechange(DBT_DEVICEARRIVAL, r"\\?\USB#VID_0781&PID_5581#W1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}")
    assert n is not None
    assert n.source == "windows_wm_devicechange"
    assert n.resolved_origin() == EventOrigin.WINDOWS_NATIVE
    assert is_physical_native_origin(n.source, n.origin) is True


# F2: Linux pyudev event translator classified as physical native
def test_indep_f2_linux_pyudev_is_native_physical():
    n = translate_udev_event("add", _FakeUdev())
    assert n is not None
    assert n.source == "linux_pyudev"
    assert n.resolved_origin() == EventOrigin.LINUX_NATIVE
    assert is_physical_native_origin(n.source, n.origin) is True


# F3: Default synthetic RawDeviceNotification MUST NOT be classified as physical
def test_indep_f3_default_notification_not_physical():
    n = RawDeviceNotification(action="arrival", instance_id="USB\\SYNTH\\1")
    assert n.resolved_origin() == EventOrigin.UNKNOWN
    assert is_physical_native_origin(n.source, n.origin) is False


# F4: Stale positive inventory after native removal MUST NOT reopen session
def test_indep_f4_stale_positive_inventory_does_not_reopen_session(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "d4"), endpoint_name="F4-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"4" * 32)
    col = _DynCol("F4-EP")
    agent = MonitoringAgent(cfg, db, collector=col, enable_native_listener=False)
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#STALE1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, source="windows_wm_devicechange", timestamp="2026-12-24T01:00:10Z"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, source="windows_wm_devicechange", timestamp="2026-12-24T01:00:15Z"))
        col.devs = [DeviceRecord(name="USB", vendor_id="0781", product_id="5581", serial_number="STALE1", instance_id=inst, hardware_class="usb_storage", bus_type="USB", endpoint_id="F4-EP")]
        col.at = "2026-12-24T01:00:12+00:00"
        agent.run_once()
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 0
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_observations") == 1  # historical record still preserved!
    finally:
        agent.stop()
        db.close()


# F5: Same device with different session_uuid MUST be rejected as SESSION_MISMATCH
def test_indep_f5_session_uuid_mismatch_rejected():
    wiz = AcceptanceWizardController(target_cycles=1)
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="a5", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", listener_verified=True, persisted=True)
    res = wiz.record_observation("removal", event_uuid="r5", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S2", session_closed=True, listener_verified=True, persisted=True)
    assert res["accepted"] is False and res["reason"] == "SESSION_MISMATCH"
    assert wiz.records["USB flash drive"].cycles_completed == 0
    assert wiz.records["USB flash drive"].status == "INCOMPLETE"


# F6: Unpersisted removal MUST NOT complete cycle
def test_indep_f6_unpersisted_removal_rejected():
    wiz = AcceptanceWizardController(target_cycles=1)
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="a6", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", persisted=True, listener_verified=True)
    res = wiz.record_observation("removal", event_uuid="r6", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", session_closed=True, persisted=False, listener_verified=True)
    assert res["accepted"] is False and res["reason"] == "REMOVAL_NOT_PERSISTED"
    assert wiz.records["USB flash drive"].cycles_completed == 0


# F7: Starting a new test MUST reset counters and archive prior run separately
def test_indep_f7_new_test_run_isolated_from_previous_synthetic_run(tmp_path: Path):
    prog = tmp_path / "f7.json"
    wiz = AcceptanceWizardController(prog, target_cycles=1)
    r1 = wiz.start_session("USB flash drive", 0, target_cycles=1, mode="synthetic")
    id1 = r1.test_run_uuid
    wiz.record_observation("arrival", event_uuid="sa", source="synthetic", device_key="D1", session_uuid="S1", is_physical=False)
    wiz.record_observation("removal", event_uuid="sr", source="synthetic", device_key="D1", session_uuid="S1", is_physical=False, session_closed=True)
    assert wiz.records["USB flash drive"].status == "SYNTHETIC_PASS"

    r2 = wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    assert r2.test_run_uuid != id1
    assert r2.cycles_completed == 0
    assert r2.duplicate_events == 0
    assert r2.identity_errors == 0
    assert r2.status == "WAITING_FOR_INSERTION"
    assert len(wiz.run_history) == 1
    assert wiz.run_history[0]["status"] == "SYNTHETIC_PASS"
