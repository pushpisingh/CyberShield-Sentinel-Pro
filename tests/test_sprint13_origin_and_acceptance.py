"""Sprint 13 additional regression tests: origin, stale ordering, session correlation, persistence, and history."""

from __future__ import annotations

import json
from pathlib import Path

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import EventOrigin, classify_event_origin, parse_utc_epoch
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def test_event_origin_classifier_and_epoch_normalization():
    assert classify_event_origin("windows_wm_devicechange") == EventOrigin.WINDOWS_NATIVE
    assert classify_event_origin("linux_pyudev") == EventOrigin.LINUX_NATIVE
    assert classify_event_origin("reconciler") == EventOrigin.RECONCILIATION
    assert classify_event_origin("synthetic") == EventOrigin.SYNTHETIC
    assert classify_event_origin("imported") == EventOrigin.IMPORTED
    assert classify_event_origin("mystery_source") == EventOrigin.UNKNOWN
    assert classify_event_origin("anything", "windows_native") == EventOrigin.WINDOWS_NATIVE
    # Z and +00:00 with differing fractional seconds compare numerically
    assert parse_utc_epoch("2026-12-24T01:00:12.5Z") > parse_utc_epoch("2026-12-24T01:00:12+00:00")
    assert parse_utc_epoch("bad-ts") is None


def test_unknown_origin_produces_unverified_origin_never_physical_pass():
    wiz = AcceptanceWizardController(target_cycles=1)
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="u1", source="custom_mystery", category="USB flash drive", device_key="D1", session_uuid="S1", persisted=True)
    res = wiz.record_observation("removal", event_uuid="u2", source="custom_mystery", category="USB flash drive", device_key="D1", session_uuid="S1", session_closed=True, persisted=True)
    assert res["accepted"] is False and res["cycles_completed"] == 0
    assert res["status"] != "PHYSICAL_PASS"


def test_missing_removal_session_duplicate_session_and_arrival_not_persisted(tmp_path: Path):
    from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
    db = Database(tmp_path / "s13.db", hmac_key=b"c" * 32)
    try:
        ensure_event_session_links_table(db)
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP13', 'EP13', '2026-01-01T00:00:00Z')")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('DEV13', 'EP13', 'D1', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")

        def _seed(arr_ev: str, rem_ev: str, sess: str) -> None:
            db.append_event(arr_ev, "DEVICE_CONNECTED", "EP13", "arr", device_uuid="DEV13")
            db.append_event(rem_ev, "DEVICE_DISCONNECTED", "EP13", "rem", device_uuid="DEV13")
            db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES (?, 'DEV13', 'EP13', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z', 1.0, 'verified_fact', 'test')", (sess,))
            record_event_session_link(db, arr_ev, "DEV13", sess, "EP13", "arrival")
            record_event_session_link(db, rem_ev, "DEV13", sess, "EP13", "removal")

        wiz = AcceptanceWizardController(target_cycles=1, endpoint_id="EP13")
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        r_arr = wiz.record_observation("arrival", event_uuid="ap1", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", persisted=False, listener_verified=True)
        assert r_arr["accepted"] is False and r_arr["reason"] == "ARRIVAL_NOT_PERSISTED"

        # Fresh isolated run with committed DB evidence rejects missing removal session
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        _seed("ok1", "ok2", "S1")
        wiz.record_observation("arrival", event_uuid="ok1", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S1", listener_verified=True, persisted=True, db=db)
        r_miss = wiz.record_observation("removal", event_uuid="ms1", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid=None, session_closed=True, listener_verified=True, persisted=True, db=db)
        assert r_miss["accepted"] is False and r_miss["reason"] == "EVIDENCE_INCOMPLETE"

        # Separate clean pair completes cleanly as PHYSICAL_PASS
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        _seed("ok3", "ok4", "S2")
        wiz.record_observation("arrival", event_uuid="ok3", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S2", listener_verified=True, persisted=True, db=db)
        assert wiz.record_observation("removal", event_uuid="ok4", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S2", session_closed=True, listener_verified=True, persisted=True, db=db)["status"] == "PHYSICAL_PASS"

        # Re-starting a new run clears completed sessions; reusing same session inside SAME multi-cycle run rejected
        wiz.start_session("USB flash drive", 0, target_cycles=2, mode="physical")
        _seed("c1a", "c1r", "S10")
        wiz.record_observation("arrival", event_uuid="c1a", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S10", listener_verified=True, persisted=True, db=db)
        assert wiz.record_observation("removal", event_uuid="c1r", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S10", session_closed=True, listener_verified=True, persisted=True, db=db)["cycles_completed"] == 1
        wiz.record_observation("arrival", event_uuid="c2a", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S10", listener_verified=True, persisted=True, db=db)
        assert wiz.record_observation("removal", event_uuid="c2r", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S10", session_closed=True, listener_verified=True, persisted=True, db=db)["reason"] == "duplicate_session_uuid"
    finally:
        db.close()


def test_agent_integration_default_synthetic_notification_cannot_yield_physical_pass(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path / "d"), endpoint_name="S13-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"3" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("S13-EP"), enable_native_listener=False)
    try:
        wiz = AcceptanceWizardController(tmp_path / "acc.json", target_cycles=1)
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        agent.attach_acceptance_controller(wiz)
        inst = r"\\?\USB#VID_0781&PID_5581#SYN1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        # Bare RawDeviceNotification defaults to source="unknown" -> MUST NOT produce PHYSICAL_PASS!
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst, bus_type="USB"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst, bus_type="USB"))
        assert wiz.records["USB flash drive"].status != "PHYSICAL_PASS"
        assert db.verify_event_chain()[0] is True
    finally:
        agent.stop()
        db.close()


def test_resume_unfinished_and_cancel_archive_history(tmp_path: Path):
    from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
    db = Database(tmp_path / "s13r.db", hmac_key=b"r" * 32)
    try:
        ensure_event_session_links_table(db)
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP13', 'EP13', '2026-01-01T00:00:00Z')")
        db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('DEV13', 'EP13', 'D1', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0)")
        db.append_event("ea", "DEVICE_CONNECTED", "EP13", "arr", device_uuid="DEV13")
        db.append_event("er", "DEVICE_DISCONNECTED", "EP13", "rem", device_uuid="DEV13")
        db.execute("INSERT INTO device_sessions (session_uuid, device_uuid, endpoint_id, connected_at, disconnected_at, duration_seconds, certainty, source) VALUES ('S1', 'DEV13', 'EP13', '2026-01-01T00:00:01Z', '2026-01-01T00:00:02Z', 1.0, 'verified_fact', 'test')")
        record_event_session_link(db, "ea", "DEV13", "S1", "EP13", "arrival")
        record_event_session_link(db, "er", "DEV13", "S1", "EP13", "removal")

        prog = tmp_path / "res.json"
        wiz = AcceptanceWizardController(prog, target_cycles=2, endpoint_id="EP13")
        wiz.start_session("USB flash drive", 0, target_cycles=2, mode="physical")
        wiz.record_observation("arrival", event_uuid="ea", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S1", listener_verified=True, persisted=True, db=db)
        wiz.record_observation("removal", event_uuid="er", source="windows_wm_devicechange", category="USB flash drive", device_uuid="DEV13", device_key="D1", session_uuid="S1", session_closed=True, listener_verified=True, persisted=True, db=db)
        wiz.pause()

        wiz2 = AcceptanceWizardController(prog, target_cycles=2)
        rec = wiz2.resume_unfinished_session("USB flash drive")
        assert rec is not None and rec.cycles_completed == 1
        wiz2.cancel_active_session()
        assert len(wiz2.run_history) == 1 and wiz2.run_history[0]["cycles_completed"] == 1
        jp = wiz2.export_json(tmp_path / "hist.json")
        assert len(json.loads(jp.read_text(encoding="utf-8"))["run_history"]) == 1
    finally:
        db.close()
