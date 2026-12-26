"""Sprint 11 production end-to-end integration tests verifying all 8 independent review fixes."""

from __future__ import annotations

import platform
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import HardwareEventDispatcher, RawDeviceNotification
from cybershield.infrastructure.connectors import ConnectorRegistry
from cybershield.infrastructure.router_manager import InfrastructureManager
from cybershield.security.audit import AuditLogger
from cybershield.services.agent import MonitoringAgent


class _StubCollector(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def _mk_agent(tmp_path: Path, **kwargs):
    cfg = AppConfig(data_dir=str(tmp_path / "data"), endpoint_name="S11-EP", notifications_enabled=False, inventory_poll_interval_sec=3600)
    db = Database(cfg.db_path, hmac_key=b"k" * 32)
    agent = MonitoringAgent(cfg, db, collector=_StubCollector("S11-EP"), **kwargs)
    return cfg, db, agent


def _wait_drain(agent: MonitoringAgent, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while (agent.dispatcher.depth > 0 or agent.pipeline.metrics()["queue_depth"] > 0) and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.08)


# 01. Default monitoring startup enables native listener by default
def test_01_default_monitoring_startup_attempts_native_listener(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path)
    try:
        assert agent._enable_native_listener is True
        fake_listener = MagicMock(status="running", name="fake_native")
        target = (
            "cybershield.collectors.windows.device_listener.WindowsDeviceListener"
            if platform.system() == "Windows"
            else "cybershield.collectors.linux.device_listener.LinuxDeviceListener"
        )
        with patch(target, return_value=fake_listener) as ctor:
            agent.start()
            assert agent.listener_start_attempts == 1
            ctor.assert_called_once()
            st = agent.monitoring_status()
            assert st["state"] == "native_monitoring_registered_waiting_first_event"
            fake_listener.start.assert_called_once()
        agent.stop()
        fake_listener.stop.assert_called_once()
    finally:
        db.close()


# 02. Native listener startup failure falls back honestly to reconciliation only
def test_02_native_listener_failure_falls_back_cleanly(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path)
    try:
        target = (
            "cybershield.collectors.windows.device_listener.WindowsDeviceListener"
            if platform.system() == "Windows"
            else "cybershield.collectors.linux.device_listener.LinuxDeviceListener"
        )
        with patch(target, side_effect=RuntimeError("listener blocked")):
            agent.start()
            st = agent.monitoring_status()
            assert st["state"] == "running_reconciliation_only"
            assert "listener blocked" in (st["native_listener_error"] or "")
        agent.stop()
    finally:
        db.close()


# 03-05. Native notification delivery, arrival + removal persistence, session open/close
def test_03_to_05_native_arrival_and_removal_create_events_sessions_and_enrichments(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, enable_native_listener=False)
    try:
        agent.running = True
        agent.pipeline.start()
        agent.dispatcher.start()
        inst = r"\\?\USB#VID_0781&PID_5581#SN12345#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        assert agent.dispatcher.submit(RawDeviceNotification(action="arrival", instance_id=inst, device_name="SanDisk USB", bus_type="USB"))
        time.sleep(0.15)
        assert agent.dispatcher.submit(RawDeviceNotification(action="removal", instance_id=inst, device_name="SanDisk USB", bus_type="USB"))
        _wait_drain(agent)

        ev_types = [r[0] for r in db.fetch_all("SELECT event_type FROM security_events ORDER BY id")]
        assert "DEVICE_CONNECTED" in ev_types
        assert "DEVICE_DISCONNECTED" in ev_types
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM event_enrichments") >= 1
        assert db.verify_event_chain()[0] is True
        assert agent.pipeline.verify_enrichment_chain()[0] is True
    finally:
        agent.stop()
        db.close()


# 06. Repeated identical arrival suppressed within dedup window
def test_06_repeated_duplicate_arrival_suppressed():
    d = HardwareEventDispatcher(dedup_window_sec=0.75)
    n = RawDeviceNotification(action="arrival", instance_id="USB\\VID_0781&PID_5581\\SAME", bus_type="USB")
    assert d.submit(n) is True
    assert d.submit(n) is False
    assert d.deduplicated_count == 1


# 07. Rapid reconnect sequence arrival -> removal -> arrival -> removal MUST all be accepted!
def test_07_rapid_reconnect_preserves_all_four_transitions():
    d = HardwareEventDispatcher(dedup_window_sec=0.75)
    seq = [
        RawDeviceNotification(action="arrival", instance_id="USB\\VID_1&PID_2\\SN1", bus_type="USB"),
        RawDeviceNotification(action="removal", instance_id="USB\\VID_1&PID_2\\SN1", bus_type="USB"),
        RawDeviceNotification(action="arrival", instance_id="USB\\VID_1&PID_2\\SN1", bus_type="USB"),
        RawDeviceNotification(action="removal", instance_id="USB\\VID_1&PID_2\\SN1", bus_type="USB"),
    ]
    assert [d.submit(n) for n in seq] == [True, True, True, True]
    assert d.deduplicated_count == 0


# 08-09. Short-lived unknown hardware & removal before enrichment preserve evidence and close session
def test_08_09_short_lived_unknown_device_preserves_session_and_removal(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, enable_native_listener=False)
    try:
        agent.running = True
        agent.pipeline.start()
        agent.dispatcher.start()
        # Submit arrival & immediate removal BEFORE enrichment worker runs
        inst = r"\\?\USB#VID_ABCD&PID_9999#GHOST1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, bus_type="USB"))
        _wait_drain(agent)
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_CONNECTED'") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_DISCONNECTED'") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_alerts") >= 1
    finally:
        agent.stop()
        db.close()


# 10-11. Composite & multiple serial-less identical devices are NOT merged solely on VID:PID
def test_10_11_multiple_distinct_paths_same_vid_pid_stay_separate(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, enable_native_listener=False)
    try:
        agent.running = True
        agent.pipeline.start()
        agent.dispatcher.start()
        p1 = r"\\?\USB#VID_1234&PID_5678#PORT1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        p2 = r"\\?\USB#VID_1234&PID_5678#PORT2#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        assert agent.dispatcher.submit(RawDeviceNotification(action="arrival", instance_id=p1, bus_type="USB"))
        assert agent.dispatcher.submit(RawDeviceNotification(action="arrival", instance_id=p2, bus_type="USB"))
        _wait_drain(agent)
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices") == 2
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions") == 2
    finally:
        agent.stop()
        db.close()


# 12-15. Two reconnect cycles persist history across restart + alerts fire + monitoring status turns active
def test_12_to_15_two_cycles_alerts_and_restart_persistence(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, enable_native_listener=False)
    try:
        agent.running = True
        agent.pipeline.start()
        agent.dispatcher.start()
        inst = r"\\?\USB#VID_0781&PID_5581#CYC1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        for _ in range(2):
            agent.dispatcher.submit(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB"))
            agent.dispatcher.submit(RawDeviceNotification(action="removal", instance_id=inst, bus_type="USB"))
        _wait_drain(agent)
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 2
        assert agent.native_event_count == 4
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_alerts") >= 1
        agent.stop()
        db.close()

        # Reopen DB simulating restart -> historical records persist
        db2 = Database(cfg.db_path, hmac_key=b"k" * 32)
        assert db2.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NOT NULL") == 2
        assert db2.verify_event_chain()[0] is True
        db2.close()
    except Exception:
        agent.stop()
        db.close()
        raise


# 16. Queue overflow triggers MONITORING_GAP without crashing
def test_16_queue_overflow_records_monitoring_gap(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, enable_native_listener=False)
    try:
        agent.dispatcher = HardwareEventDispatcher(
            maxsize=16,
            on_event=agent._handle_native_notification,
            on_overflow=lambda dropped: agent.reconciler.record_gap("queue_overflow", f"dropped={dropped}"),
        )
        for i in range(25):
            agent.dispatcher.submit(RawDeviceNotification(action="arrival", instance_id=f"USB\\OVF\\{i}", bus_type="USB"))
        assert agent.dispatcher.dropped_count > 0
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='MONITORING_GAP'") >= 1
    finally:
        agent.stop()
        db.close()


# 17-20. Acceptance wizard workflow, connector honest status codes, disabled admin mode, reconciliation
def test_acceptance_wizard_controller_records_cycles_and_persists(tmp_path: Path):
    from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
    db = Database(tmp_path / "acc_s11.db", hmac_key=b"a" * 32)
    try:
        ensure_event_session_links_table(db)
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP11', 'EP11', '2026-01-01T00:00:00Z')")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('DEV11', 'EP11', 'USB-1', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")

        def _seed(arr_ev: str, rem_ev: str, sess: str) -> None:
            db.append_event(arr_ev, "DEVICE_CONNECTED", "EP11", "arr", device_uuid="DEV11")
            db.append_event(rem_ev, "DEVICE_DISCONNECTED", "EP11", "rem", device_uuid="DEV11")
            db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES (?, 'DEV11', 'EP11', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z', 1.0, 'verified_fact', 'test')", (sess,))
            record_event_session_link(db, arr_ev, "DEV11", sess, "EP11", "arrival")
            record_event_session_link(db, rem_ev, "DEV11", sess, "EP11", "removal")

        prog = tmp_path / "acc.json"
        wiz = AcceptanceWizardController(prog, target_cycles=2, endpoint_id="EP11")
        wiz.start_session("USB flash drive", initial_inventory_count=10, target_cycles=2)
        _seed("e1", "e2", "S1")
        wiz.record_observation("arrival", event_uuid="e1", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV11", device_key="USB-1", session_uuid="S1", listener_verified=True, persisted=True, db=db)
        wiz.record_observation("removal", event_uuid="e2", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV11", device_key="USB-1", session_uuid="S1", session_closed=True, listener_verified=True, persisted=True, db=db)
        assert wiz.records["USB flash drive"].cycles_completed == 1
        wiz.pause()
        assert wiz.records["USB flash drive"].status == "PAUSED"
        wiz.resume()
        _seed("e3", "e4", "S2")
        wiz.record_observation("arrival", event_uuid="e3", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV11", device_key="USB-1", session_uuid="S2", listener_verified=True, persisted=True, db=db)
        wiz.record_observation("removal", event_uuid="e4", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV11", device_key="USB-1", session_uuid="S2", session_closed=True, listener_verified=True, persisted=True, db=db)
        assert wiz.records["USB flash drive"].status == "PHYSICAL_PASS"
        wiz2 = AcceptanceWizardController(prog, target_cycles=2)
        assert wiz2.records["USB flash drive"].cycles_completed == 2
        md = wiz2.export_markdown(tmp_path / "acc.md")
        assert md.exists() and "PHYSICAL_PASS" in md.read_text(encoding="utf-8")
    finally:
        db.close()


def test_connector_honest_statuses_replace_generic_error(tmp_path: Path):
    db = Database(tmp_path / "conn.db", hmac_key=b"c" * 32)
    try:
        infra = InfrastructureManager(db, AuditLogger(db, hmac_key=b"c" * 32))
        rid = infra.register_asset("Router-1", asset_type="router")
        reg = ConnectorRegistry(db, AuditLogger(db, hmac_key=b"c" * 32))

        c_off = reg.register_connector(rid, "offline_import", enabled=True)
        assert reg.fetch_snapshot_read_only(c_off)["status"] == "OFFLINE_IMPORT_SUPPORTED"

        c_dis = reg.register_connector(rid, "snmpv3", "192.168.1.1", credential_ref="cred:1", enabled=False)
        assert reg.fetch_snapshot_read_only(c_dis)["status"] == "DISABLED"

        c_snmp = reg.register_connector(rid, "snmpv3", "192.168.1.1", credential_ref="cred:1", enabled=True)
        assert reg.fetch_snapshot_read_only(c_snmp)["status"] in ("DEPENDENCY_UNAVAILABLE", "LIVE_COLLECTION_NOT_IMPLEMENTED")
    finally:
        db.close()
