"""Sprint 17 regression suite: F28 commit-gated credit, F29 mandatory run-ID binding & migration, F30 optical media exclusion."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.linux.device_listener import translate_udev_event
from cybershield.core.config import AppConfig
from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database
from cybershield.database.consistency import ensure_event_session_links_table
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import resolve_acceptance_category
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def _setup_agent(tmp_path: Path, name: str):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="S17-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"7" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("S17-EP"), enable_native_listener=False)
    wiz = AcceptanceWizardController(cfg.data_path / "acc.json", target_cycles=1, endpoint_id="S17-EP")
    agent.attach_acceptance_controller(wiz)
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    agent._enable_native_listener = True
    agent._listener_generation = 1
    agent._listener_instance_token = "tok-17"
    agent._native_listener = SimpleNamespace(status="running")
    cb = agent._make_listener_callback(1, "tok-17")
    agent.dispatcher.start()
    return cfg, db, agent, wiz, cb


def _wait_drain(agent: MonitoringAgent) -> None:
    deadline = time.monotonic() + 5.0
    while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.1)


def test_f28_missing_link_db_error_and_positive_control(tmp_path: Path):
    # 1. Missing link -> 0 cycles, INCOMPLETE, automatic_receipt_verified=False
    _cfg, db, agent, wiz, cb = _setup_agent(tmp_path, "miss")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F28M#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        with patch("cybershield.services.agent.record_event_session_link", return_value=None):
            cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
            _wait_drain(agent)
            cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
            _wait_drain(agent)
        assert wiz.records["USB flash drive"].cycles_completed == 0
        assert wiz.records["USB flash drive"].status == "INCOMPLETE"
        assert wiz.status_snapshot()["automatic_receipt_verified"] is False
        assert wiz.last_rejection_reason == "event_session_links_missing"
    finally:
        agent.stop()
        db.close()

    # 2. Failed DB read during verification -> rejected cleanly without awarding credit
    _cfg2, db2, agent2, wiz2, cb2 = _setup_agent(tmp_path, "dberr")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F28E#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb2(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _wait_drain(agent2)
        real_fetch = db2.fetch_all

        def boom(sql, params=()):
            if "event_session_links" in sql:
                raise RuntimeError("simulated read failure")
            return real_fetch(sql, params)

        with patch.object(db2, "fetch_all", side_effect=boom):
            cb2(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
            _wait_drain(agent2)
        assert wiz2.records["USB flash drive"].cycles_completed == 0
        assert "db_verification_error" in (wiz2.last_rejection_reason or "")
        assert wiz2.status_snapshot()["automatic_receipt_verified"] is False
    finally:
        agent2.stop()
        db2.close()

    # 3. Positive control: full links committed -> PHYSICAL_PASS, automatic=True, operator_confirmed=False
    cfg3, db3, agent3, wiz3, cb3 = _setup_agent(tmp_path, "pos")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F28P#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb3(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _wait_drain(agent3)
        cb3(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _wait_drain(agent3)
        cyc_id = wiz3.cycle_events[-1]["cycle_uuid"]
        assert wiz3.verify_linked_records(db3, cyc_id)["ok"] is True
        assert wiz3.records["USB flash drive"].cycles_completed == 1
        snap = wiz3.status_snapshot()
        assert snap["automatic_receipt_verified"] is True
        assert snap["operator_confirmed"] is False
        assert db3.verify_event_chain()[0] is True
        assert agent3.pipeline.verify_enrichment_chain()[0] is True
        # Backup & restore preserves links and chains
        bk_path, _digest = backup_database(db3.db_path, tmp_path / "bk")
        rest_path = tmp_path / "rest.db"
        restore_database(bk_path, rest_path)
        db_rest = Database(rest_path, hmac_key=b"7" * 32)
        try:
            assert wiz3.verify_linked_records(db_rest, cyc_id)["ok"] is True
            assert db_rest.verify_event_chain()[0] is True
        finally:
            db_rest.close()
    finally:
        agent3.stop()
        db3.close()


def test_f29_run_id_binding_archived_runs_and_legacy_table_migration(tmp_path: Path):
    _cfg, db, agent, wiz, cb = _setup_agent(tmp_path, "f29")
    try:
        inst = r"\\?\USB#VID_0781&PID_5581#F29A#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _wait_drain(agent)
        cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst, device_name="USB flash drive", bus_type="USB"))
        _wait_drain(agent)
        cyc_id = wiz.cycle_events[-1]["cycle_uuid"]
        run_1 = wiz.records["USB flash drive"].test_run_uuid
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is True

        # Start a new run -> Run 1 archived, still verifiable against its archived run record
        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is True

        # One missing run ID
        orig_pair = [dict(e) for e in wiz.cycle_events]
        wiz.cycle_events[0].pop("test_run_uuid", None)
        assert wiz.verify_linked_records(db, cyc_id)["reason"] == "missing_run_id"

        # Both missing run IDs
        wiz.cycle_events[1].pop("test_run_uuid", None)
        assert wiz.verify_linked_records(db, cyc_id)["reason"] == "missing_run_id"

        # Identical but unrelated run ID
        wiz.cycle_events[0]["test_run_uuid"] = "unrelated-run-uuid"
        wiz.cycle_events[1]["test_run_uuid"] = "unrelated-run-uuid"
        assert wiz.verify_linked_records(db, cyc_id)["reason"] == "unknown_run_id"

        # Restore original -> still valid
        wiz.cycle_events = orig_pair
        assert wiz.verify_linked_records(db, cyc_id)["test_run_uuid"] == run_1
    finally:
        agent.stop()
        db.close()

    # Legacy event_session_links migration adds nullable test_run_uuid & cycle_uuid cleanly
    leg_db = Database(tmp_path / "legacy.db", hmac_key=b"l" * 32)
    try:
        leg_db.execute("DROP TABLE IF EXISTS event_session_links")
        leg_db.execute(
            "CREATE TABLE event_session_links (event_uuid TEXT PRIMARY KEY, device_uuid TEXT NOT NULL, session_uuid TEXT NOT NULL, endpoint_id TEXT NOT NULL, action TEXT NOT NULL, recorded_at TEXT NOT NULL)"
        )
        ensure_event_session_links_table(leg_db)
        cols = {str(r["name"]) for r in leg_db.fetch_all("PRAGMA table_info(event_session_links)")}
        assert "test_run_uuid" in cols and "cycle_uuid" in cols
    finally:
        leg_db.close()


def test_f30_optical_drive_and_block_categories():
    optical_usb = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sr0", properties={"ID_BUS": "usb", "ID_TYPE": "cd", "ID_CDROM": "1", "DEVTYPE": "disk"})
    optical_dvd = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sr1", properties={"ID_BUS": "usb", "ID_CDROM_DVD": "1", "DEVTYPE": "disk"})
    empty_reader = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdc", properties={"ID_BUS": "usb", "DEVTYPE": "disk", "ID_DRIVE_FLASH_SD": "1"})
    usb_flash = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdd", properties={"ID_BUS": "usb", "DEVTYPE": "disk", "ID_TYPE": "disk", "ID_MODEL": "SanDisk"})
    usb_part = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdd1", properties={"ID_BUS": "usb", "DEVTYPE": "partition"})
    nvme = SimpleNamespace(subsystem="block", sys_path="/sys/devices/pci0/nvme0n1", properties={"ID_BUS": "nvme", "DEVTYPE": "disk"})
    unknown_bus = SimpleNamespace(subsystem="block", sys_path="/sys/block/sda", properties={"DEVTYPE": "disk"})
    comp_iface = SimpleNamespace(subsystem="usb", sys_path="/sys/devices/usb1/1-2:1.1", properties={"DEVTYPE": "usb_interface"})

    n_opt = translate_udev_event("add", optical_usb)
    assert n_opt.details["id_cdrom"] == "1" and n_opt.details["id_type"] == "cd"
    assert resolve_acceptance_category(n_opt) is None
    assert resolve_acceptance_category(translate_udev_event("add", optical_dvd)) is None
    assert resolve_acceptance_category(translate_udev_event("add", empty_reader)) == "Memory card reader"
    assert resolve_acceptance_category(translate_udev_event("add", usb_flash)) == "USB flash drive"
    assert resolve_acceptance_category(translate_udev_event("add", usb_part)) is None
    assert resolve_acceptance_category(translate_udev_event("add", nvme)) is None
    assert resolve_acceptance_category(translate_udev_event("add", unknown_bus)) is None
    assert resolve_acceptance_category(translate_udev_event("add", comp_iface)) is None
