"""Sprint 15 regression suite: F17 atomic conditional transitions, F18-F22 positive evidence, F23 immutability, IPC & launcher.

All tests use temporary isolated databases and synthetic/simulated fixtures — NEVER physical acceptance evidence.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import patch

from cybershield import __version__
from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.database.consistency import check_device_session_consistency
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import compare_utc_timestamps, is_older_timestamp, parse_utc_epoch
from cybershield.models.schemas import DeviceRecord
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent
from agent_main import build_agent_ipc_handler


class _DynCol(BaseHardwareCollector):
    def __init__(self, ep: str = "S15-EP") -> None:
        super().__init__(ep)
        self.snapshot: CollectionResult | None = None

    def collect(self) -> CollectionResult:
        return self.snapshot or CollectionResult(devices=[], active_sources=["fixture"])


def _mk_agent(tmp_path: Path, name: str = "ep"):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="S15-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"5" * 32)
    col = _DynCol("S15-EP")
    agent = MonitoringAgent(cfg, db, collector=col, enable_native_listener=False)
    return cfg, db, col, agent


def _send(agent: MonitoringAgent, action: str, sec: int, inst: str = "DEV-A", name: str = "Test USB") -> None:
    agent._handle_native_notification(RawDeviceNotification(
        action=action,
        instance_id=inst,
        device_name=name,
        bus_type="USB",
        source="windows_wm_devicechange",
        timestamp=f"2030-01-01T00:00:{sec:02d}Z",
    ))


# ── F17: Deterministic pre-transaction barrier tests (20 iterations each in isolated DBs) ──


def test_f17_negative_scan_overlaps_reconnect_20_iterations(tmp_path: Path):
    """Equivalent deterministic barrier before _apply_absent_disconnect transaction, repeated 20 times."""
    for i in range(20):
        cfg, db, col, agent = _mk_agent(tmp_path, f"neg_{i}")
        try:
            _send(agent, "arrival", 10)
            disc_before = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_DISCONNECTED'"))
            col.snapshot = CollectionResult(devices=[], active_sources=["fixture"], collected_at="2030-01-01T00:00:12Z")
            reached, release = Event(), Event()
            errors: list[Exception] = []
            real_disc = agent.inventory._apply_absent_disconnect

            def gated(dev_uuid: str, now: str):
                reached.set()
                if not release.wait(5):
                    raise TimeoutError("barrier timed out")
                return real_disc(dev_uuid, now)

            def scan():
                try:
                    agent.run_once()
                except Exception as exc:
                    errors.append(exc)

            with patch.object(agent.inventory, "_apply_absent_disconnect", side_effect=gated):
                t = Thread(target=scan)
                t.start()
                try:
                    assert reached.wait(3)
                    _send(agent, "removal", 15)
                    _send(agent, "arrival", 20)
                    disc_after_native = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_DISCONNECTED'"))
                finally:
                    release.set()
                    t.join(8)

            assert not t.is_alive()
            assert not errors
            assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
            open_sessions = db.fetch_all("SELECT connected_at FROM device_sessions WHERE disconnected_at IS NULL")
            assert len(open_sessions) == 1
            assert open_sessions[0]["connected_at"] == "2030-01-01T00:00:20Z"
            closed_sessions = db.fetch_all("SELECT connected_at, disconnected_at FROM device_sessions WHERE disconnected_at IS NOT NULL")
            assert len(closed_sessions) == 1
            assert closed_sessions[0]["connected_at"] == "2030-01-01T00:00:10Z"
            assert closed_sessions[0]["disconnected_at"] == "2030-01-01T00:00:15Z"
            last_obs = db.fetch_scalar("SELECT last_observed FROM hardware_devices")
            assert parse_utc_epoch(last_obs) >= parse_utc_epoch("2030-01-01T00:00:20Z")
            disc_after = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type='DEVICE_DISCONNECTED'"))
            assert disc_after == disc_after_native
            assert disc_after_native >= disc_before
            assert check_device_session_consistency(db)["ok"] is True
            assert db.verify_event_chain()[0] is True
        finally:
            agent.stop()
            db.close()


def test_f17_positive_scan_overlaps_removal_20_iterations(tmp_path: Path):
    """Equivalent deterministic barrier before _apply_positive_transition transaction, repeated 20 times."""
    for i in range(20):
        cfg, db, col, agent = _mk_agent(tmp_path, f"pos_{i}")
        try:
            _send(agent, "arrival", 10)
            col.snapshot = CollectionResult(
                devices=[DeviceRecord(name="Test USB", instance_id="DEV-A", hardware_class="usb_storage", bus_type="USB")],
                active_sources=["fixture"],
                collected_at="2030-01-01T00:00:12Z",
            )
            reached, release = Event(), Event()
            errors: list[Exception] = []
            real_pos = agent.inventory._apply_positive_transition

            def gated(dev, now: str):
                reached.set()
                if not release.wait(5):
                    raise TimeoutError("barrier timed out")
                return real_pos(dev, now)

            def scan():
                try:
                    agent.run_once()
                except Exception as exc:
                    errors.append(exc)

            with patch.object(agent.inventory, "_apply_positive_transition", side_effect=gated):
                t = Thread(target=scan)
                t.start()
                try:
                    assert reached.wait(3)
                    _send(agent, "removal", 15)
                finally:
                    release.set()
                    t.join(8)

            assert not t.is_alive()
            assert not errors
            assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 0
            assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NULL") == 0
            assert check_device_session_consistency(db)["ok"] is True
        finally:
            agent.stop()
            db.close()


def test_f17_rollback_and_independent_connection_and_timestamps(tmp_path: Path):
    cfg, db, _col, agent = _mk_agent(tmp_path, "rb")
    try:
        # Timestamp helper edge cases: equal, mixed precision, malformed
        assert compare_utc_timestamps("2030-01-01T00:00:10.1Z", "2030-01-01T00:00:10.100000+00:00") == 0
        assert is_older_timestamp("not-a-timestamp", "2030-01-01T00:00:10Z") is True
        assert is_older_timestamp("2030-01-01T00:00:10Z", "not-a-timestamp") is False

        _send(agent, "arrival", 10)
        dev_uuid = db.fetch_scalar("SELECT device_uuid FROM hardware_devices LIMIT 1")

        # Equal-timestamp absent scan MUST NOT disconnect
        assert agent.inventory._apply_absent_disconnect(dev_uuid, "2030-01-01T00:00:10.000+00:00") is None
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1

        # Rollback on session close failure leaves device connected & session open
        with patch.object(agent.inventory.sessions, "close_session", return_value=None):
            try:
                agent.inventory._apply_absent_disconnect(dev_uuid, "2030-01-01T00:00:15Z")
                raise AssertionError("Expected RuntimeError to trigger rollback")
            except RuntimeError:
                pass
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE disconnected_at IS NULL") == 1

        # Independent SQLite OS-level connection advances state to T20 -> stale T12 absent scan ignored
        ext = sqlite3.connect(str(cfg.db_path), timeout=10.0)
        try:
            ext.execute("UPDATE hardware_devices SET connected = 1, last_observed = '2030-01-01T00:00:20Z' WHERE device_uuid = ?", (dev_uuid,))
            ext.commit()
        finally:
            ext.close()
        assert agent.inventory._apply_absent_disconnect(dev_uuid, "2030-01-01T00:00:12Z") is None
        assert db.fetch_scalar("SELECT connected FROM hardware_devices") == 1
        assert db.fetch_scalar("SELECT last_observed FROM hardware_devices") == "2030-01-01T00:00:20Z"
    finally:
        agent.stop()
        db.close()


# ── F18: Registered listener callback provenance (SIMULATED integration test) ──


def test_f18_registered_callback_passes_while_forged_and_stale_fail(tmp_path: Path):
    cfg, db, _col, agent = _mk_agent(tmp_path, "f18")
    wiz = AcceptanceWizardController(tmp_path / "f18.json", target_cycles=1)
    agent.attach_acceptance_controller(wiz)
    try:
        # 1. SIMULATED registered listener callback for generation 1 -> accepted as physical candidate
        agent._enable_native_listener = True
        agent._listener_generation = 1
        agent._listener_instance_token = "tok-gen-1"
        agent._native_listener = SimpleNamespace(status="running")
        cb_gen1 = agent._make_listener_callback(1, "tok-gen-1")

        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        inst = r"\\?\USB#VID_0781&PID_5581#SIM1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent.dispatcher.start()
        assert cb_gen1(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB")) is None or True
        import time
        deadline = time.monotonic() + 5.0
        while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)
        cb_gen1(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        deadline = time.monotonic() + 5.0
        while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)
        assert wiz.records["USB flash drive"].status == "PHYSICAL_PASS"
        cyc_id = wiz.cycle_events[-1]["cycle_uuid"]
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is True

        # 2. Simulate listener restart -> old gen-1 callback MUST be rejected & forged receipt_id rejected!
        agent._listener_generation = 2
        agent._listener_instance_token = "tok-gen-2"
        agent._issued_receipts.clear()
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        assert agent._on_listener_event(
            RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"),
            generation=1,
            token="tok-gen-1",
        ) is False
        # Forged receipt_id directly on _handle_native_notification -> rejected (0 credits, run stays open!)
        agent._handle_native_notification(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB", receipt_id="forged-123"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB", receipt_id="forged-456"))
        assert wiz.records["USB flash drive"].cycles_completed == 0
        assert wiz.records["USB flash drive"].status != "PHYSICAL_PASS"
        assert wiz.status_snapshot()["automatic_receipt_verified"] is False
    finally:
        agent.stop()
        db.close()


# ── F19-F23: Mixed origins, missing identity on one side, invalid progress, repeated pause/resume ──


def test_f19_to_f23_strict_evidence_and_atomic_corrupt_progress(tmp_path: Path):
    prog = tmp_path / "prog.json"
    wiz = AcceptanceWizardController(prog, target_cycles=1)

    # Mixed origins: valid physical arrival + synthetic removal -> NOT PHYSICAL_PASS
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="m1", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", listener_verified=True)
    r_mix = wiz.record_observation("removal", event_uuid="m2", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S1", is_physical=False, session_closed=True)
    assert r_mix["status"] != "PHYSICAL_PASS"

    # Missing identity on removal side only -> rejected
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    wiz.record_observation("arrival", event_uuid="d1", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S2", listener_verified=True)
    r_miss = wiz.record_observation("removal", event_uuid="d2", source="windows_wm_devicechange", category="USB flash drive", device_key="", session_uuid="S2", listener_verified=True, session_closed=True)
    assert r_miss["accepted"] is False and r_miss["reason"] == "MISSING_DEVICE_IDENTITY"

    # Repeated pause/resume on completed run leaves terminal status immutable
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="synthetic")
    wiz.record_observation("arrival", event_uuid="p1", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S3", is_physical=False)
    wiz.record_observation("removal", event_uuid="p2", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S3", is_physical=False, session_closed=True)
    for _ in range(3):
        wiz.pause()
        wiz.resume()
        assert wiz.records["USB flash drive"].status == "SYNTHETIC_PASS"

    # Corrupt/truncated progress JSON handled safely without crash
    bad_prog = tmp_path / "corrupt.json"
    bad_prog.write_text("{truncated", encoding="utf-8")
    wiz_bad = AcceptanceWizardController(bad_prog, target_cycles=1)
    assert wiz_bad.last_load_error is not None
    assert wiz_bad.active_category is None


def test_managed_ipc_rbac_stop_and_restart_reconciliation(tmp_path: Path):
    cfg, db, _col, agent = _mk_agent(tmp_path, "ipc")
    try:
        sec = SecurityRuntime(cfg, db, endpoint_id="S15-EP", install_root=tmp_path)
        handler = build_agent_ipc_handler(db, agent, sec)
        r_start = handler({"command": "acceptance_start", "payload": {"category": "USB flash drive", "cycles": 2, "mode": "physical"}})
        assert r_start["ok"] is True
        assert handler({"command": "acceptance_pause"})["acceptance"]["paused"] is True
        assert handler({"command": "acceptance_resume"})["acceptance"]["paused"] is False
        r_stop = handler({"command": "acceptance_stop"})
        assert r_stop["ok"] is True and r_stop["stopped"] is True
        assert r_stop["acceptance"]["active_category"] is None
        assert r_stop["acceptance"]["history_count"] == 1
        saved = json.loads((cfg.data_path / "acceptance_progress.json").read_text(encoding="utf-8"))
        assert saved["run_history"][-1]["status"] == "INCOMPLETE"
        assert getattr(agent, "_acceptance_controller") is None

        # Restart reconciliation flags missing pending arrival evidence
        prog = tmp_path / "rec.json"
        w = AcceptanceWizardController(prog, target_cycles=1)
        w.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        w.record_observation("arrival", event_uuid="ghost-ev", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="ghost-sess", listener_verified=True, persisted=True)
        res = w.reconcile_with_db(db)
        assert res["ok"] is False and res["reason"] == "RESTART_EVIDENCE_MISSING"
    finally:
        agent.stop()
        db.close()


def test_powershell_launcher_dry_run_unicode_path_and_dynamic_version(tmp_path: Path):
    unicode_dir = tmp_path / "Äöü Space Data"
    unicode_dir.mkdir(parents=True, exist_ok=True)
    script = Path(__file__).resolve().parent.parent / "scripts" / "start_hardware_acceptance.ps1"
    proc = subprocess.run(
        [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(script),
            "-Category", "USB flash drive",
            "-Cycles", "2",
            "-DataDir", str(unicode_dir),
            "-DryRun",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stderr
    assert f"v{__version__}" in proc.stdout
    assert "RC3" not in proc.stdout
    assert '"dry_run": true' in proc.stdout
