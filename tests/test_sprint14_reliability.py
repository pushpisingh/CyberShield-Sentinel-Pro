"""Sprint 14 supplementary regression tests: F8-F16, DB consistency diagnostic, category inference, and concurrency."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.database.consistency import check_device_session_consistency
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import resolve_acceptance_category
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def test_db_consistency_diagnostic_detects_anomalies_without_mutating(tmp_path: Path):
    db = Database(tmp_path / "cons.db", hmac_key=b"c" * 32)
    try:
        db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('E', 'E', '2026-01-01T00:00:00Z')")
        # Clean DB
        assert check_device_session_consistency(db)["ok"] is True

        # Connected device WITHOUT open session
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('d1', 'E', 'Orphan USB', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)")
        res = check_device_session_consistency(db)
        assert res["ok"] is False and len(res["connected_without_open_session"]) == 1

        # Disconnected device WITH open session + negative duration
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('d2', 'E', 'Ghost', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")
        db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, certainty, source) VALUES ('s1', 'd2', 'E', '2026-01-01T00:00:00Z', 'verified_fact', 'test')")
        db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES ('s2', 'd2', 'E', '2026-01-01T00:00:10Z', '2026-01-01T00:00:05Z', -5.0, 'verified_fact', 'test')")
        res2 = check_device_session_consistency(db)
        assert len(res2["disconnected_with_open_session"]) == 1
        assert len(res2["negative_durations"]) == 1
    finally:
        db.close()


def test_resolve_acceptance_category_maps_subsystems_and_classes():
    assert resolve_acceptance_category(SimpleNamespace(details={"subsystem": "video4linux"}, bus_type="USB", instance_id="/sys/video0", device_name="")) == "Webcam"
    assert resolve_acceptance_category(SimpleNamespace(details={"subsystem": "bluetooth"}, bus_type="Bluetooth", instance_id="", device_name="")) == "USB Bluetooth adapter"
    assert resolve_acceptance_category(SimpleNamespace(details={"subsystem": "net"}, bus_type="USB", instance_id="", device_name="RTL8812 WiFi")) == "USB Wi-Fi adapter"
    assert resolve_acceptance_category(SimpleNamespace(details={"subsystem": "net"}, bus_type="USB", instance_id="", device_name="ASIX LAN")) == "USB Ethernet adapter"
    assert resolve_acceptance_category(SimpleNamespace(details={}, bus_type="USB", instance_id="", device_name="Logitech Keyboard")) == "USB keyboard"
    assert resolve_acceptance_category(SimpleNamespace(details={}, bus_type="USB", instance_id="", device_name="USB Mouse")) == "USB mouse"
    assert resolve_acceptance_category(SimpleNamespace(details={}, bus_type="USB", instance_id="", device_name="USB 3.0 Hub")) == "USB hub"
    assert resolve_acceptance_category(SimpleNamespace(details={"subsystem": "block"}, bus_type="USB", instance_id="", device_name="")) == "USB flash drive"
    assert resolve_acceptance_category(SimpleNamespace(details={}, bus_type="USB", instance_id="", device_name="SD Card Reader")) == "Memory card reader"
    assert resolve_acceptance_category(SimpleNamespace(details={}, bus_type="USB", instance_id="", device_name="Mystery")) is None


def test_cycle_uuid_consistent_across_pause_resume_and_distinct_across_cycles(tmp_path: Path):
    from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
    db = Database(tmp_path / "cyc.db", hmac_key=b"d" * 32)
    try:
        ensure_event_session_links_table(db)
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP14', 'EP14', '2026-01-01T00:00:00Z')")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('DEV14', 'EP14', 'D1', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")

        def _seed(arr_ev: str, rem_ev: str, sess: str) -> None:
            db.append_event(arr_ev, "DEVICE_CONNECTED", "EP14", "arr", device_uuid="DEV14")
            db.append_event(rem_ev, "DEVICE_DISCONNECTED", "EP14", "rem", device_uuid="DEV14")
            db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES (?, 'DEV14', 'EP14', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z', 1.0, 'verified_fact', 'test')", (sess,))
            record_event_session_link(db, arr_ev, "DEV14", sess, "EP14", "arrival")
            record_event_session_link(db, rem_ev, "DEV14", sess, "EP14", "removal")

        prog = tmp_path / "cyc.json"
        wiz = AcceptanceWizardController(prog, target_cycles=2, endpoint_id="EP14")
        wiz.start_session("USB flash drive", 0, target_cycles=2, mode="physical")
        _seed("e1a", "e1r", "S1")
        r1a = wiz.record_observation("arrival", event_uuid="e1a", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV14", device_key="D1", session_uuid="S1", listener_verified=True, persisted=True, db=db)
        wiz.pause()
        wiz2 = AcceptanceWizardController(prog, target_cycles=2)
        wiz2.resume()
        r1r = wiz2.record_observation("removal", event_uuid="e1r", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV14", device_key="D1", session_uuid="S1", session_closed=True, listener_verified=True, persisted=True, db=db)
        assert r1a["cycle_uuid"] == r1r["cycle_uuid"]

        _seed("e2a", "e2r", "S2")
        r2a = wiz2.record_observation("arrival", event_uuid="e2a", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV14", device_key="D1", session_uuid="S2", listener_verified=True, persisted=True, db=db)
        r2r = wiz2.record_observation("removal", event_uuid="e2r", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV14", device_key="D1", session_uuid="S2", session_closed=True, listener_verified=True, persisted=True, db=db)
        assert r2a["cycle_uuid"] == r2r["cycle_uuid"]
        assert r2a["cycle_uuid"] != r1a["cycle_uuid"]
        assert r2r["status"] == "PHYSICAL_PASS"
    finally:
        db.close()


def test_delayed_arrival_and_removal_preserve_consistency_and_events(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "ord"), endpoint_name="ORD", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"o" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("ORD"), enable_native_listener=False)
    try:
        # Arrival T10, removal T15, delayed arrival T12 -> stays disconnected (0, 0)
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id="D-ORD", bus_type="USB", timestamp="2030-01-01T00:00:10Z"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id="D-ORD", bus_type="USB", timestamp="2030-01-01T00:00:15Z"))
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id="D-ORD", bus_type="USB", timestamp="2030-01-01T00:00:12+00:00"))
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 0
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NULL") == 0
        assert check_device_session_consistency(db)["ok"] is True

        # Reconnect T20, delayed removal T15 -> stays connected (1, 1)
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id="D-ORD", bus_type="USB", timestamp="2030-01-01T00:00:20Z"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id="D-ORD", bus_type="USB", timestamp="2030-01-01T00:00:15Z"))
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NULL") == 1
        assert check_device_session_consistency(db)["ok"] is True
        assert db.verify_event_chain()[0] is True
    finally:
        agent.stop()
        db.close()
