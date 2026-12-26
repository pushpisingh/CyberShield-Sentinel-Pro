"""Sprint 12 canonical device identity, idempotent session, reconciliation safety, and evidence-based acceptance tests."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from agent_main import build_agent_ipc_handler
from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.identity import resolve_canonical_device_uuid
from cybershield.models.schemas import DeviceRecord
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent


class _DynamicCollector(BaseHardwareCollector):
    def __init__(self, endpoint_id: str) -> None:
        super().__init__(endpoint_id)
        self.devices: list[DeviceRecord] = []
        self.unavailable: dict[str, str] = {}
        self.collected_at: str | None = None

    def collect(self) -> CollectionResult:
        kw = {"devices": list(self.devices), "active_sources": ["stub"], "unavailable_sources": dict(self.unavailable)}
        if self.collected_at:
            kw["collected_at"] = self.collected_at
        return CollectionResult(**kw)


def _mk_agent(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "data"), endpoint_name="S12-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"c" * 32)
    col = _DynamicCollector("S12-EP")
    agent = MonitoringAgent(cfg, db, collector=col, enable_native_listener=False)
    return cfg, db, col, agent


# CASE 1 (Tests 01-04): native arrival -> matching inventory -> native removal -> empty inventory
# MUST yield: 1 hardware_device, 1 session, 1 connect event, 1 disconnect event!
def test_case1_canonical_identity_single_device_single_session(tmp_path: Path):
    _cfg, db, col, agent = _mk_agent(tmp_path)
    try:
        agent.run_once()  # 1. Empty initial inventory
        inst = r"\\?\USB#VID_0781&PID_5581#SN999#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, device_name="SanDisk USB", bus_type="USB", timestamp="2026-12-24T01:00:00Z"))
        col.devices = [DeviceRecord(name="SanDisk USB", manufacturer="SanDisk", vendor_id="0781", product_id="5581", serial_number="SN999", instance_id=inst, hardware_class="usb_storage", bus_type="USB", endpoint_id="S12-EP")]
        col.collected_at = "2026-12-24T01:00:05Z"
        agent.run_once()  # 3. Matching inventory while connected
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, device_name="SanDisk USB", bus_type="USB", timestamp="2026-12-24T01:00:10Z"))
        col.devices = []
        col.collected_at = "2026-12-24T01:00:15Z"
        agent.run_once()  # 5. Empty final inventory

        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type IN ('DEVICE_CONNECTED','STORAGE_MOUNTED','DEVICE_RECONNECTED')") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_DISCONNECTED'") == 1
        assert db.verify_event_chain()[0] is True
    finally:
        agent.stop()
        db.close()


# Test 05 & 06: Two genuine reconnections -> 2 sessions; repeated identical inventory -> 0 extra events
def test_two_reconnections_and_repeated_inventory_idempotence(tmp_path: Path):
    _cfg, db, col, agent = _mk_agent(tmp_path)
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#CYC2#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB", timestamp="2026-12-24T01:00:00Z"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, bus_type="USB", timestamp="2026-12-24T01:00:05Z"))
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB", timestamp="2026-12-24T01:00:10Z"))
        col.devices = [DeviceRecord(name="USB", vendor_id="0781", product_id="5581", serial_number="CYC2", instance_id=inst, hardware_class="usb_storage", bus_type="USB", endpoint_id="S12-EP")]
        col.collected_at = "2026-12-24T01:00:12Z"
        agent.run_once()
        before_ev = db.fetch_scalar("SELECT COUNT(*) FROM security_events")
        agent.run_once()  # identical repeated inventory
        after_ev = db.fetch_scalar("SELECT COUNT(*) FROM security_events")
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 2
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert after_ev == before_ev
    finally:
        agent.stop()
        db.close()


# Test 07-09: Stale inventory timestamp & partial inventory MUST NOT falsely disconnect connected device
def test_partial_and_stale_inventory_do_not_falsely_disconnect(tmp_path: Path):
    _cfg, db, col, agent = _mk_agent(tmp_path)
    try:
        inst = r"\\?\USB#VID_1111&PID_2222#LIVE1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB", timestamp="2026-12-24T02:00:10Z"))
        # Partial inventory omitting device -> MUST remain connected!
        col.devices = []
        col.unavailable = {"wmi_pnp": "Temporarily unavailable"}
        col.collected_at = "2026-12-24T02:00:15Z"
        agent.run_once()
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NULL") == 1

        # Complete BUT STALE scan (older than native arrival) -> MUST remain connected!
        col.unavailable = {}
        col.collected_at = "2026-12-24T02:00:05Z"
        agent.run_once()
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
    finally:
        agent.stop()
        db.close()


# Test 10, 11, 23, 25: Serial-less distinct devices, composite interfaces, and approval preservation
def test_serialless_distinct_composite_and_approval_preserved(tmp_path: Path):
    _cfg, db, col, agent = _mk_agent(tmp_path)
    try:
        p1 = r"\\?\USB#VID_1234&PID_5678#PORT1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        p2 = r"\\?\USB#VID_1234&PID_5678#PORT2#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        u1, _ = resolve_canonical_device_uuid(db, "S12-EP", instance_id=p1, vendor_id="1234", product_id="5678")
        u2, _ = resolve_canonical_device_uuid(db, "S12-EP", instance_id=p2, vendor_id="1234", product_id="5678")
        assert u1 != u2

        # Composite: keyboard + storage interfaces with distinct instance_ids stay distinct
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=p1, device_name="Composite KBD", bus_type="USB", timestamp="2026-12-24T03:00:00Z"))
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=p2, device_name="Composite Store", bus_type="USB", timestamp="2026-12-24T03:00:01Z"))
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices") == 2

        # Approve p1 -> subsequent inventory enrichment MUST preserve approval_status='approved'
        db.execute("UPDATE hardware_devices SET approval_status='approved' WHERE UPPER(instance_id)=UPPER(?)", (p1,))
        col.devices = [
            DeviceRecord(name="Composite KBD Enriched", manufacturer="Logitech", vendor_id="1234", product_id="5678", instance_id=p1, hardware_class="usb_keyboard", bus_type="USB", endpoint_id="S12-EP"),
            DeviceRecord(name="Composite Store Enriched", manufacturer="Logitech", vendor_id="1234", product_id="5678", instance_id=p2, hardware_class="usb_storage", bus_type="USB", endpoint_id="S12-EP"),
        ]
        col.collected_at = "2026-12-24T03:00:05Z"
        agent.run_once()
        status = db.fetch_scalar("SELECT approval_status FROM hardware_devices WHERE UPPER(instance_id)=UPPER(?)", (p1,))
        assert status == "approved"
    finally:
        agent.stop()
        db.close()


# CASES 2, 3, 4 (Tests 13-18): Evidence-based positive physical acceptance validation
def test_acceptance_rejects_synthetic_as_physical_unmatched_and_unclosed(tmp_path: Path):
    from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
    prog = tmp_path / "acc_s12.json"

    # CASE 2 (F34): Synthetic observations in physical mode MUST NOT exhaust target or become PHYSICAL_PASS
    w_syn = AcceptanceWizardController(target_cycles=1)
    w_syn.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    w_syn.record_observation("arrival", event_uuid="s1", source="synth", category="USB flash drive", device_key="DEV-1", session_uuid="SYN-1", is_physical=False, persisted=True)
    res_syn = w_syn.record_observation("removal", event_uuid="s2", source="synth", category="USB flash drive", device_key="DEV-1", session_uuid="SYN-1", is_physical=False, session_closed=True, persisted=True)
    assert res_syn["accepted"] is False and res_syn["cycles_completed"] == 0
    assert w_syn.records["USB flash drive"].status != "PHYSICAL_PASS"

    # CASE 3: Unmatched arrival & removal -> INCOMPLETE (0 cycles!)
    w_mis = AcceptanceWizardController(target_cycles=1)
    w_mis.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    w_mis.record_observation("arrival", event_uuid="m1", source="windows_wm_devicechange", category="USB flash drive", device_key="DEV-A", session_uuid="S1", is_physical=True, listener_verified=True, persisted=True)
    res_mis = w_mis.record_observation("removal", event_uuid="m2", source="windows_wm_devicechange", category="USB flash drive", device_key="DEV-B", session_uuid="S1", is_physical=True, session_closed=True, listener_verified=True, persisted=True)
    assert res_mis["accepted"] is False and res_mis["reason"] == "DEVICE_MISMATCH"
    assert w_mis.records["USB flash drive"].cycles_completed == 0
    assert w_mis.records["USB flash drive"].status == "INCOMPLETE"

    # CASE 4: Removal without confirmed session_closed -> INCOMPLETE (0 cycles!)
    w_open = AcceptanceWizardController(target_cycles=1)
    w_open.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    w_open.record_observation("arrival", event_uuid="o1", source="windows_wm_devicechange", category="USB flash drive", device_key="DEV-C", session_uuid="S2", is_physical=True, listener_verified=True, persisted=True)
    res_open = w_open.record_observation("removal", event_uuid="o2", source="windows_wm_devicechange", category="USB flash drive", device_key="DEV-C", session_uuid="S2", is_physical=True, session_closed=False, listener_verified=True, persisted=True)
    assert res_open["accepted"] is False and res_open["reason"] == "SESSION_NOT_CLOSED"
    assert w_open.records["USB flash drive"].cycles_completed == 0

    # Tests 16-18: Unrelated category rejected, duplicate event_uuid rejected, valid committed physical pass persists & restores
    db = Database(tmp_path / "acc_s12.db", hmac_key=b"b" * 32)
    try:
        ensure_event_session_links_table(db)
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP12', 'EP12', '2026-01-01T00:00:00Z')")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('DEV12', 'EP12', 'DEV-1', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")
        db.append_event("ev-dup", "DEVICE_CONNECTED", "EP12", "arr", device_uuid="DEV12")
        db.append_event("ev-rm", "DEVICE_DISCONNECTED", "EP12", "rem", device_uuid="DEV12")
        db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES ('S3', 'DEV12', 'EP12', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z', 1.0, 'verified_fact', 'test')")
        record_event_session_link(db, "ev-dup", "DEV12", "S3", "EP12", "arrival")
        record_event_session_link(db, "ev-rm", "DEV12", "S3", "EP12", "removal")

        w_ok = AcceptanceWizardController(prog, target_cycles=1, endpoint_id="EP12")
        w_ok.start_session("USB flash drive", 2, target_cycles=1, mode="physical")
        assert w_ok.record_observation("arrival", event_uuid="cat-bad", source="windows_wm_devicechange", device_key="X", session_uuid="S3", category="Webcam", persisted=True)["reason"] == "unrelated_category"
        assert w_ok.record_observation("arrival", event_uuid="ev-dup", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV12", device_key="DEV-1", session_uuid="S3", is_physical=True, listener_verified=True, persisted=True, db=db)["accepted"] is True
        assert w_ok.record_observation("removal", event_uuid="ev-dup", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV12", device_key="DEV-1", session_uuid="S3", is_physical=True, session_closed=True, listener_verified=True, persisted=True, db=db)["reason"] == "duplicate_event_uuid"
        fin = w_ok.record_observation("removal", event_uuid="ev-rm", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV12", device_key="DEV-1", session_uuid="S3", is_physical=True, session_closed=True, listener_verified=True, persisted=True, db=db)
        assert fin["status"] == "PHYSICAL_PASS"
        assert AcceptanceWizardController(prog, target_cycles=1).records["USB flash drive"].status == "PHYSICAL_PASS"
        jpath = w_ok.export_json(tmp_path / "acc.json")
        assert json.loads(jpath.read_text(encoding="utf-8"))["records"]["USB flash drive"]["status"] == "PHYSICAL_PASS"
    finally:
        db.close()


# CASE 5 (Tests 19-21): Managed GUI IPC acceptance delegates cleanly to active agent
def test_managed_agent_ipc_acceptance_lifecycle(tmp_path: Path):
    cfg, db, _col, agent = _mk_agent(tmp_path)
    try:
        sec = SecurityRuntime(cfg, db, endpoint_id="S12-EP", install_root=tmp_path)
        handler = build_agent_ipc_handler(db, agent, sec)
        r_start = handler({"command": "acceptance_start", "payload": {"category": "USB flash drive", "cycles": 2, "mode": "physical"}})
        assert r_start["ok"] is True and r_start["acceptance"]["active_category"] == "USB flash drive"
        assert handler({"command": "acceptance_pause"})["acceptance"]["paused"] is True
        assert handler({"command": "acceptance_resume"})["acceptance"]["paused"] is False
        assert handler({"command": "acceptance_status"})["acceptance"]["active_category"] == "USB flash drive"
        r_stop = handler({"command": "acceptance_stop"})
        assert r_stop["ok"] is True and r_stop["stopped"] is True
        assert r_stop["acceptance"]["active_category"] is None
        assert getattr(agent, "_acceptance_controller") is None
    finally:
        agent.stop()
        db.close()


# Test 24: Application restart restores open session state & closes cleanly on later removal
def test_restart_restores_open_session_and_closes_on_removal(tmp_path: Path):
    cfg, db, _col, agent = _mk_agent(tmp_path)
    inst = r"\\?\USB#VID_0781&PID_5581#RESTART1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
    agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB", timestamp="2026-12-24T04:00:00Z"))
    agent.stop()
    db.close()

    # Simulated restart with brand-new MonitoringAgent instance
    db2 = Database(cfg.db_path, hmac_key=b"c" * 32)
    agent2 = MonitoringAgent(cfg, db2, collector=_DynamicCollector("S12-EP"), enable_native_listener=False)
    try:
        agent2._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, bus_type="USB", timestamp="2026-12-24T04:00:30Z"))
        assert db2.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
        assert db2.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert db2.verify_event_chain()[0] is True
    finally:
        agent2.stop()
        db2.close()
