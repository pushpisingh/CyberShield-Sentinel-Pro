"""Sprint 16 regression suite: F24 block transport, F25 explicit persistence, F26 event_session_links, F27 two-process recovery & responsive TopBar."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.collectors.linux.device_listener import translate_udev_event
from cybershield.collectors.windows.device_listener import DBT_DEVICEARRIVAL, translate_wm_devicechange
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.event_origin import resolve_acceptance_category
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent
from cybershield.services.local_ipc import send_ipc_command
from agent_main import build_agent_ipc_handler


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def _mk_agent(tmp_path: Path, name: str = "s16"):
    cfg = AppConfig(data_dir=str(tmp_path / name), endpoint_name="S16-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"6" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("S16-EP"), enable_native_listener=False)
    return cfg, db, agent


def test_f24_linux_block_transport_partitions_and_windows_interface_paths():
    nvme = SimpleNamespace(subsystem="block", sys_path="/sys/devices/pci0/nvme0n1", properties={"ID_BUS": "nvme", "DEVTYPE": "disk"})
    sata = SimpleNamespace(subsystem="block", sys_path="/sys/devices/pci0/sda", properties={"ID_BUS": "ata", "DEVTYPE": "disk"})
    loop = SimpleNamespace(subsystem="block", sys_path="/sys/devices/virtual/block/loop0", properties={"DEVTYPE": "disk"})
    unknown_bus = SimpleNamespace(subsystem="block", sys_path="/sys/block/xvd0", properties={"DEVTYPE": "disk"})
    usb_disk = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdb", properties={"ID_BUS": "usb", "DEVTYPE": "disk", "ID_MODEL": "SanDisk Ultra"})
    usb_part = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdb1", properties={"ID_BUS": "usb", "DEVTYPE": "partition"})
    card_reader = SimpleNamespace(subsystem="block", sys_path="/sys/devices/usb1/sdc", properties={"ID_BUS": "usb", "DEVTYPE": "disk", "ID_DRIVE_FLASH_SD": "1"})
    usb_iface = SimpleNamespace(subsystem="usb", sys_path="/sys/devices/usb1/1-1:1.0", properties={"DEVTYPE": "usb_interface"})

    assert resolve_acceptance_category(translate_udev_event("add", nvme)) is None
    assert translate_udev_event("add", nvme).bus_type == "NVMe"
    assert resolve_acceptance_category(translate_udev_event("add", sata)) is None
    assert translate_udev_event("add", sata).bus_type == "SATA"
    assert resolve_acceptance_category(translate_udev_event("add", loop)) is None
    assert resolve_acceptance_category(translate_udev_event("add", unknown_bus)) is None
    assert resolve_acceptance_category(translate_udev_event("add", usb_disk)) == "USB flash drive"
    assert resolve_acceptance_category(translate_udev_event("add", usb_part)) is None
    assert resolve_acceptance_category(translate_udev_event("add", card_reader)) == "Memory card reader"
    assert resolve_acceptance_category(translate_udev_event("add", usb_iface)) is None

    # Realistic Windows USB interface path without fabricated friendly name -> remains unresolved (no false credit)
    win_n = translate_wm_devicechange(DBT_DEVICEARRIVAL, r"\\?\USB#VID_0781&PID_5581#SN123#{A5DCBF10-6530-11D2-901F-00C04FB951ED}")
    assert win_n is not None and win_n.source == "windows_wm_devicechange"


def test_f25_omitted_persistence_rejected_in_physical_and_allowed_in_synthetic(tmp_path: Path):
    wiz = AcceptanceWizardController(tmp_path / "f25.json", target_cycles=1, endpoint_id="S16-EP")
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
    r_arr = wiz.record_observation("arrival", event_uuid="a1", source="windows_wm_devicechange", category="USB flash drive", device_key="D1", session_uuid="S1", listener_verified=True, is_physical=True)
    assert r_arr["accepted"] is False and r_arr["reason"] == "ARRIVAL_NOT_PERSISTED"
    assert wiz.records["USB flash drive"].status != "PHYSICAL_PASS"
    snap = wiz.status_snapshot()
    assert snap["automatic_receipt_verified"] is False and snap["operator_confirmed"] is False

    # Synthetic workflow still succeeds when `persisted` is omitted
    wiz.start_session("USB flash drive", 0, target_cycles=1, mode="synthetic")
    wiz.record_observation("arrival", event_uuid="sa", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S2", is_physical=False)
    r_rem = wiz.record_observation("removal", event_uuid="sr", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S2", is_physical=False, session_closed=True)
    assert r_rem["status"] == "SYNTHETIC_PASS"


def test_f26_event_session_links_positive_and_negative_via_agent(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, "f26")
    wiz = AcceptanceWizardController(tmp_path / "f26.json", target_cycles=1, endpoint_id="S16-EP")
    agent.attach_acceptance_controller(wiz)
    try:
        agent._enable_native_listener = True
        agent._listener_generation = 1
        agent._listener_instance_token = "tok-1"
        agent._native_listener = SimpleNamespace(status="running")
        cb = agent._make_listener_callback(1, "tok-1")

        wiz.start_session("USB flash drive", 0, target_cycles=1, mode="physical")
        inst_a = r"\\?\USB#VID_0781&PID_5581#F26A#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent.dispatcher.start()
        cb(RawDeviceNotification(action="arrival", source="windows_wm_devicechange", instance_id=inst_a, device_name="USB flash drive", bus_type="USB"))
        deadline = time.monotonic() + 5.0
        while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)
        cb(RawDeviceNotification(action="removal", source="windows_wm_devicechange", instance_id=inst_a, device_name="USB flash drive", bus_type="USB"))
        deadline = time.monotonic() + 5.0
        while agent.dispatcher.depth > 0 and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)

        cyc_id = wiz.cycle_events[-1]["cycle_uuid"]
        pos = wiz.verify_linked_records(db, cyc_id)
        assert pos["ok"] is True, pos
        assert db.verify_event_chain()[0] is True
        assert agent.pipeline.verify_enrichment_chain()[0] is True

        # Tamper link in memory: swapped action order -> rejected
        saved_events = list(wiz.cycle_events)
        wiz.cycle_events = [saved_events[-1], saved_events[-2]]
        assert wiz.verify_linked_records(db, cyc_id)["ok"] is False
        wiz.cycle_events = saved_events

        # Second device session -> pairing device A's events with device B's session MUST fail
        inst_b = r"\\?\USB#VID_0781&PID_5581#F26B#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
        agent._handle_native_notification(RawDeviceNotification(action="arrival", instance_id=inst_b, device_name="USB flash drive", bus_type="USB", timestamp="2030-01-01T00:00:10Z"))
        agent._handle_native_notification(RawDeviceNotification(action="removal", instance_id=inst_b, device_name="USB flash drive", bus_type="USB", timestamp="2030-01-01T00:00:15Z"))
        sessions = db.fetch_all("SELECT session_uuid, device_uuid FROM device_sessions ORDER BY rowid")
        assert len(sessions) == 2
        bad_pair = [dict(e, cycle_uuid="bad-cyc", session_uuid=sessions[1]["session_uuid"]) for e in saved_events[-2:]]
        wiz.cycle_events.extend(bad_pair)
        assert wiz.verify_linked_records(db, "bad-cyc")["ok"] is False
    finally:
        agent.stop()
        db.close()


def test_f27_two_process_agent_replacement_recovers_run_via_ipc(tmp_path: Path):
    """Real cross-process recovery: Agent Process 1 starts+pauses+exits -> Agent Process 2 restores & resumes same run UUID over authenticated IPC."""
    data_dir = tmp_path / "two_proc_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CYBERSHIELD_DATA_DIR"] = str(data_dir)
    env["CYBERSHIELD_IPC_PORT"] = "49188"
    env["CYBERSHIELD_ENDPOINT_NAME"] = "TWO-PROC-EP"
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    tok_path = data_dir / "keys" / "ipc.token"

    script = (
        "import sys, time, signal\n"
        "from cybershield.core.config import load_config\n"
        "from cybershield.database.connection import Database\n"
        "from cybershield.security.authentication import generate_ipc_token\n"
        "from cybershield.security.crypto import load_or_create_hmac_key\n"
        "from cybershield.security.runtime import SecurityRuntime\n"
        "from cybershield.services.agent import MonitoringAgent\n"
        "from cybershield.services.local_ipc import LocalIPCServer\n"
        "from agent_main import build_agent_ipc_handler\n"
        "cfg = load_config()\n"
        "hmac_k = load_or_create_hmac_key(cfg.keys_path / 'hmac_chain.key')\n"
        "db = Database(cfg.db_path, hmac_key=hmac_k)\n"
        "sec = SecurityRuntime(cfg, db, endpoint_id=cfg.endpoint_name)\n"
        "agent = MonitoringAgent(cfg, db, enable_native_listener=False, deployment_role='agent')\n"
        "tok = generate_ipc_token()\n"
        "(cfg.keys_path / 'ipc.token').write_text(tok, encoding='utf-8')\n"
        "ipc = LocalIPCServer('127.0.0.1', 49188, tok, build_agent_ipc_handler(db, agent, sec))\n"
        "ipc.start()\n"
        "print('READY', flush=True)\n"
        "stop = [False]\n"
        "signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))\n"
        "try:\n"
        "    while not stop[0]:\n"
        "        time.sleep(0.1)\n"
        "finally:\n"
        "    ipc.stop(); agent.stop(); db.close()\n"
    )

    def _wait_ready(proc):
        for _ in range(80):
            if tok_path.exists():
                tok = tok_path.read_text(encoding="utf-8").strip()
                try:
                    if send_ipc_command("127.0.0.1", 49188, tok, "ping", timeout=1.0).get("ok"):
                        return tok
                except Exception:
                    pass
            time.sleep(0.15)
        raise TimeoutError("Agent process failed to become IPC-ready")

    p1 = subprocess.Popen([sys.executable, "-c", script], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        tok1 = _wait_ready(p1)
        r_start = send_ipc_command("127.0.0.1", 49188, tok1, "acceptance_start", {"category": "USB flash drive", "cycles": 20, "mode": "physical"})
        assert r_start["ok"] is True
        run_id = r_start["acceptance"]["record"]["test_run_uuid"]
        assert send_ipc_command("127.0.0.1", 49188, tok1, "acceptance_pause")["acceptance"]["paused"] is True
    finally:
        p1.terminate()
        p1.wait(timeout=10)
        tok_path.unlink(missing_ok=True)

    p2 = subprocess.Popen([sys.executable, "-c", script], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        tok2 = _wait_ready(p2)
        r_res = send_ipc_command("127.0.0.1", 49188, tok2, "acceptance_resume")
        assert r_res["ok"] is True and r_res["restored"] is True
        assert r_res["acceptance"]["record"]["test_run_uuid"] == run_id
        assert r_res["acceptance"]["paused"] is False
    finally:
        p2.terminate()
        p2.wait(timeout=10)


def test_f27_negative_restore_cases(tmp_path: Path):
    cfg, db, agent = _mk_agent(tmp_path, "f27neg")
    sec = SecurityRuntime(cfg, db, endpoint_id="S16-EP", install_root=tmp_path)
    h = build_agent_ipc_handler(db, agent, sec)
    try:
        # 1. No saved run
        r_none = h({"command": "acceptance_resume"})
        assert r_none["ok"] is False and r_none["error"] == "NO_SAVED_RUN"

        # 2. Corrupt file
        prog = cfg.data_path / "acceptance_progress.json"
        prog.write_text("{broken", encoding="utf-8")
        r_corrupt = h({"command": "acceptance_resume"})
        assert r_corrupt["ok"] is False and "CORRUPT_PROGRESS" in r_corrupt["error"]

        # 3. Endpoint mismatch
        wiz = AcceptanceWizardController(prog, target_cycles=5, endpoint_id="OTHER-EP")
        wiz.start_session("USB flash drive", 0, target_cycles=5, mode="physical")
        wiz.pause()
        r_ep = h({"command": "acceptance_resume"})
        assert r_ep["ok"] is False and "ENDPOINT_MISMATCH" in r_ep["error"]

        # 4. Already complete run (fresh file with matching endpoint_id)
        prog_done = cfg.data_path / "acceptance_progress.json"
        prog_done.unlink(missing_ok=True)
        wiz_done = AcceptanceWizardController(prog_done, target_cycles=1, endpoint_id="S16-EP")
        wiz_done.start_session("USB flash drive", 0, target_cycles=1, mode="synthetic")
        wiz_done.record_observation("arrival", event_uuid="c1", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S1", is_physical=False)
        wiz_done.record_observation("removal", event_uuid="c2", source="synthetic", category="USB flash drive", device_key="D1", session_uuid="S1", is_physical=False, session_closed=True)
        r_done = h({"command": "acceptance_resume"})
        assert r_done["ok"] is False and r_done["error"] == "RUN_ALREADY_COMPLETE"
    finally:
        agent.stop()
        db.close()
