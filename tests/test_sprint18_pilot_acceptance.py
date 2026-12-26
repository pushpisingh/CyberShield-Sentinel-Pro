"""Sprint 18 pilot acceptance tests: F31 atomic link rollback & conflict, F32 archived verification, F33 DB-required physical mode, F34 non-exhaustion."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.database.consistency import update_event_link_run_cycle
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def _mk(tmp_path: Path, name: str, *, target: int = 1):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="S18-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"8" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("S18-EP"), enable_native_listener=False)
    wiz = AcceptanceWizardController(cfg.data_path / "acc.json", target_cycles=target, endpoint_id="S18-EP")
    agent.attach_acceptance_controller(wiz)
    wiz.start_session("USB flash drive", 0, target_cycles=target, mode="physical")
    agent._enable_native_listener = True
    agent._listener_generation = 1
    agent._listener_instance_token = "tok-18"
    agent._native_listener = SimpleNamespace(status="running")
    cb = agent._make_listener_callback(1, "tok-18")
    agent.dispatcher.start()
    return cfg, db, agent, wiz, cb


def _drain(agent: MonitoringAgent) -> None:
    deadline = time.monotonic() + 5.0
    while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.08)


def test_f31_second_write_rollback_ownership_conflict_and_idempotent_retry(tmp_path: Path):
    _cfg, db, agent, wiz, cb = _mk(tmp_path, "f31")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F31A#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)
        cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)

        arr_ev, rem_ev = wiz.cycle_events[-2]["event_uuid"], wiz.cycle_events[-1]["event_uuid"]
        cyc_id = wiz.cycle_events[-1]["cycle_uuid"]
        run_id = wiz.records["USB flash drive"].test_run_uuid

        # Idempotent retry of the identical pair succeeds
        update_event_link_run_cycle(db, [arr_ev, rem_ev], test_run_uuid=run_id, cycle_uuid=cyc_id)
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is True

        # Conflicting ownership rejected without mutating rows
        try:
            update_event_link_run_cycle(db, [arr_ev, rem_ev], test_run_uuid="other-run", cycle_uuid=cyc_id)
            raise AssertionError("Expected ownership conflict")
        except ValueError as exc:
            assert "OWNERSHIP_CONFLICT" in str(exc)

        # Second write failure rolls back BOTH rows atomically
        db.execute("UPDATE event_session_links SET test_run_uuid=NULL, cycle_uuid=NULL")
        real_tx = db.transaction
        from contextlib import contextmanager

        @contextmanager
        def _fail_second():
            with real_tx() as conn:
                class _Proxy:
                    def __init__(self, c):
                        self._c = c
                        self._updates = 0

                    def execute(self, sql, params=()):
                        if sql.lstrip().upper().startswith("UPDATE EVENT_SESSION_LINKS"):
                            self._updates += 1
                            if self._updates == 2:
                                raise sqlite3.OperationalError("simulated second write failure")
                        return self._c.execute(sql, params)

                yield _Proxy(conn)

        with patch.object(db, "transaction", side_effect=_fail_second):
            try:
                update_event_link_run_cycle(db, [arr_ev, rem_ev], test_run_uuid=run_id, cycle_uuid=cyc_id)
                raise AssertionError("Expected second-write rollback")
            except sqlite3.OperationalError:
                pass
        rows = db.fetch_all("SELECT test_run_uuid, cycle_uuid FROM event_session_links WHERE event_uuid IN (?, ?)", (arr_ev, rem_ev))
        assert all(r["test_run_uuid"] is None and r["cycle_uuid"] is None for r in rows)
        assert db.verify_event_chain()[0] is True
    finally:
        agent.stop()
        db.close()


def test_f32_archived_pair_positive_and_negative_binding(tmp_path: Path):
    _cfg, db, agent, wiz, cb = _mk(tmp_path, "f32")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F32A#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)
        cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)
        cyc_id = wiz.cycle_events[-1]["cycle_uuid"]
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        # Positive archived verification (links still intact)
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is True
        # Negative after losing persisted run/cycle binding
        db.execute("UPDATE event_session_links SET test_run_uuid=NULL, cycle_uuid=NULL")
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is False
    finally:
        agent.stop()
        db.close()


def test_f33_and_f34_no_db_and_mixed_sequence_keeps_physical_run_open(tmp_path: Path):
    _cfg, db, agent, wiz, cb = _mk(tmp_path, "f34", target=1)
    try:
        # 1. Direct call with no DB -> DB_VERIFICATION_REQUIRED, 0 credit
        wiz.record_observation("arrival", event_uuid="nd1", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="SN1", persisted=True, listener_verified=True, is_physical=True)
        r_nodb = wiz.record_observation("removal", event_uuid="nd2", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="SN1", persisted=True, listener_verified=True, is_physical=True, session_closed=True)
        assert r_nodb["accepted"] is False and r_nodb["reason"] == "DB_VERIFICATION_REQUIRED"
        assert wiz.records["USB flash drive"].cycles_completed == 0

        # 2. Mixed sequence: synthetic pair + unrelated peripheral MUST NOT exhaust physical target
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        wiz.record_observation("arrival", event_uuid="sy1", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="SS1", persisted=True, is_physical=False, db=db)
        r_sy = wiz.record_observation("removal", event_uuid="sy2", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="SS1", persisted=True, is_physical=False, session_closed=True, db=db)
        assert r_sy["accepted"] is False and r_sy["cycles_completed"] == 0
        assert wiz.awaiting_action == "insert"

        # Unrelated webcam rejected
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id="VID_046D&PID_0825#CAM1", device_name="Logitech Webcam", bus_type="USB"))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 0
        assert wiz.awaiting_action == "insert"

        # Subsequent real candidate pair via registered callback completes cleanly!
        inst = r"\\?\USB#VID_0781&PID_5581#F34REAL#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)
        cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 1
        assert wiz.records["USB flash drive"].status == "PHYSICAL_PASS"
        assert wiz.status_snapshot()["automatic_receipt_verified"] is True
        assert wiz.status_snapshot()["operator_confirmed"] is False
    finally:
        agent.stop()
        db.close()
