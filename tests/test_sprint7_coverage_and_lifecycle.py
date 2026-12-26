"""Sprint 7 tests: 1,000-op connection lifecycle, frozen _MEIPASS resources, timeline periods, startup recovery, cache/dispatcher/agent lifecycle, and GUI map."""

from __future__ import annotations

import os
import sqlite3
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import psutil
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.collectors.base import BaseHardwareCollector
from cybershield.core.config import AppConfig, resources_dir
from cybershield.core.time_utils import to_iso, utc_now
from cybershield.database.connection import Database
from cybershield.gui.widgets.common import MiniBarChart
from cybershield.gui.widgets.relationship_map import DeviceRelationshipMapWidget
from cybershield.hardware.device_cache import DeviceCache
from cybershield.hardware.event_dispatcher import HardwareEventDispatcher, RawDeviceNotification
from cybershield.hardware.reconciliation import ReconciliationCoordinator
from cybershield.hardware.session_manager import SessionManager
from cybershield.infrastructure.router_manager import InfrastructureManager
from cybershield.models.schemas import DeviceRecord
from cybershield.services.agent import MonitoringAgent


def test_1000_op_connection_lifecycle_no_leaks(tmp_path: Path):
    db = Database(tmp_path / "life.db", hmac_key=b"l" * 32)
    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for j in range(100):
                db.append_event(
                    f"lc-{worker_id}-{j}", "DEVICE_OBSERVED", "EP-LC", f"op {j}",
                    timestamp="2026-12-23T00:00:00Z",
                )
                _ = db.fetch_scalar("SELECT COUNT(*) FROM security_events")
        except Exception as exc:
            errors.append(exc)
        finally:
            db.close_thread_connection()

    # 10 worker threads * 100 operations = 1,000 representative concurrent DB write+read pairs
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert not errors
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_events") == 1_000
    # Worker thread connections were released immediately; only main thread connection remains
    assert db.active_connection_count() == 1
    db.close()
    assert db.active_connection_count() == 0
    with pytest.raises(sqlite3.ProgrammingError):
        db.get_connection()


def test_frozen_meipass_resource_resolution(tmp_path: Path):
    fake_res = tmp_path / "cybershield" / "resources"
    fake_res.mkdir(parents=True)
    with patch.object(sys, "_MEIPASS", str(tmp_path), create=True):
        assert resources_dir() == fake_res


def test_session_manager_all_timeline_periods(tmp_path: Path):
    db = Database(tmp_path / "tl.db")
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP1', 'EP1', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed) VALUES ('d1', 'EP1', 'Key', 'usb_keyboard', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    sm = SessionManager(db)
    y_ts = to_iso(utc_now() - timedelta(days=1))
    sm.open_session("d1", "EP1", connected_at=y_ts, device_name="Key", device_category="usb_keyboard", approval_status="approved")
    assert len(sm.query_timeline(period="yesterday", endpoint_id="EP1", approval_status="approved")) == 1
    assert len(sm.query_timeline(period="7d")) == 1
    assert len(sm.query_timeline(period="30d")) == 1
    assert len(sm.query_timeline(period="custom", start_iso="2020-01-01T00:00:00Z", end_iso="2099-01-01T00:00:00Z")) == 1
    db.close()


def test_startup_recovery_gap_and_cache_dispatcher_edges(tmp_path: Path):
    db = Database(tmp_path / "sr.db", hmac_key=b"r" * 32)
    old_ts = to_iso(utc_now() - timedelta(hours=2))
    db.execute("INSERT INTO agent_health (endpoint_id, reported_at, status) VALUES ('EP1', ?, 'healthy')", (old_ts,))
    rec = ReconciliationCoordinator(db, "EP1", lambda: {"ok": True})
    rec.handle_startup_recovery(max_expected_gap_sec=60.0)
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type = 'MONITORING_GAP'") == 1
    db.close()

    cache = DeviceCache()
    d = DeviceRecord(device_uuid="u1", name="Mouse", hardware_class="usb_mouse", instance_id="USB\\M1")
    cache.put(d)
    assert cache.get_by_uuid("u1") is not None
    assert cache.get_by_instance("usb\\m1") is not None
    assert len(cache.active_devices()) == 1 and len(cache) == 1
    assert cache.mark_removed("MISSING") is None

    def _boom(_n):
        raise RuntimeError("cb fail")

    disp = HardwareEventDispatcher(on_event=_boom)
    disp.start()
    disp.submit(RawDeviceNotification(action="arrival", instance_id="USB\\E1"))
    time.sleep(0.15)
    disp.stop()


def test_agent_start_stop_lifecycle_and_gui_widgets(qtbot, tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="LC-EP", inventory_poll_interval_sec=60)
    db = Database(cfg.db_path, hmac_key=b"a" * 32)
    agent = MonitoringAgent(cfg, db, collector=BaseHardwareCollector("LC-EP"), enable_native_listener=False)
    agent.start()
    time.sleep(0.25)
    agent.stop()
    assert db.fetch_scalar("SELECT COUNT(*) FROM agent_health") >= 1

    # InfrastructureManager helper rule routing + list methods
    im = InfrastructureManager(db)
    for param in ("remote_admin", "admin_account", "dns", "port_forward", "firewall", "syslog", "ssid", "misc"):
        assert isinstance(im._rule_for_diffs([type("D", (), {"parameter": param})()]), str)
    rid = im.register_asset("SW-1", asset_type="switch")
    assert len(im.list_assets("switch")) == 1
    assert len(im.list_assets()) == 1
    assert im.list_diffs(rid) == []

    # Widgets render cleanly with zero exceptions
    chart = MiniBarChart("Test")
    chart.set_data([("USB", 5, "#38BDF8"), ("RAM", 2, "#22C55E")])
    qtbot.addWidget(chart)
    chart.resize(400, 220)
    chart.repaint()

    rmap = DeviceRelationshipMapWidget()
    qtbot.addWidget(rmap)
    rmap.populate("LC-EP", [
        {"name": "Board", "bus_type": "System", "hardware_class": "motherboard", "approval_status": "approved", "connected": 1},
        {"name": "Old USB", "bus_type": "USB", "hardware_class": "usb_storage", "approval_status": "restricted", "connected": 0},
        {"name": "TPM", "bus_type": "SPI", "hardware_class": "tpm", "integrity_status": "unverified", "connected": 1},
    ], [{"name": "SW-1", "asset_type": "switch", "config_integrity_status": "unverified"}])
    rmap.graph.zoom_by(1.2)
    rmap.graph.reset_view()
    rmap.graph.resize(500, 340)
    rmap.graph.repaint()
    db.close()
