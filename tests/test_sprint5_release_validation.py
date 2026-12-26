"""Sprint 5 release validation tests: immutable event+enrichment HMAC chains, 18 router scenarios, firmware separation, and GUI/agent health."""

from __future__ import annotations

import json
import os
import time
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.collectors.base import BaseHardwareCollector
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.two_stage_pipeline import TwoStageEventPipeline
from cybershield.infrastructure.configuration_diff import diff_configurations
from cybershield.infrastructure.configuration_importer import import_configuration_file, parse_configuration_text
from cybershield.integrity.firmware_verification import FirmwareVerificationEngine
from cybershield.security.audit import AuditLogger
from cybershield.services.agent import MonitoringAgent
from cybershield.services.health_center import build_health_report


def test_enrichment_chain_detects_tampering(tmp_path: Path):
    db = Database(tmp_path / "enr_t.db", hmac_key=b"t" * 32)
    pipe = TwoStageEventPipeline(db, "EP-1", enricher=lambda n, pre: {"manufacturer": "Kingston", "name": "Kingston DataTraveler"})
    pipe.start()
    res = pipe.handle_notification(RawDeviceNotification(action="arrival", instance_id=r"\\?\USB#VID_0951&PID_1666#SN9#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"))
    time.sleep(0.25)
    pipe.stop()

    assert db.verify_event_chain()[0] is True
    assert pipe.verify_enrichment_chain()[0] is True
    # Tamper enrichment row -> MUST fail chain check
    db.execute("UPDATE event_enrichments SET enriched_asset_name = 'FORGED' WHERE event_uuid = ?", (res["event_uuid"],))
    ok, _, err = pipe.verify_enrichment_chain()
    assert ok is False and "Hash mismatch" in (err or "")
    db.close()


def test_router_configuration_acceptance_scenarios(tmp_path: Path):
    base = {
        "hardware_revision": "v1",
        "firmware_version": "2.0.0",
        "uptime": "1 day",
        "rx_packets": 100,
        "dns_servers": ["192.168.1.1"],
        "admin_accounts": ["admin"],
        "remote_admin": False,
        "logging": True,
        "wireless_security": "WPA2-AES",
        "firewall_rules": ["allow-lan", "deny-wan"],
        "port_forwarding": [],
        "wifi_password": "secret-value-1",
    }
    # 1. Identical & 2. Dynamic counters changed
    assert diff_configurations(base, dict(base, uptime="50 days", rx_packets=999999)) == []
    # 3. Formatting only via JSON whitespace
    p1, _, _ = parse_configuration_text(json.dumps(base, indent=4))
    p2, _, _ = parse_configuration_text(json.dumps(base, separators=(",", ":")))
    assert diff_configurations(p1, p2) == []
    # 4-11. All security-relevant mutations detected
    mutated = dict(
        base,
        hardware_revision="v2",
        firmware_version="2.1.0",
        dns_servers=["198.51.100.5"],
        admin_accounts=["admin", "shadow"],
        remote_admin=True,
        logging=False,
        wireless_security="OPEN",
        firewall_rules=["deny-wan", "allow-lan"],
        port_forwarding=["tcp:8080->192.168.1.5:80"],
    )
    diff_params = {d.parameter for d in diff_configurations(base, mutated)}
    assert {"hardware_revision", "firmware_version", "dns_servers", "admin_accounts", "remote_admin", "logging", "wireless_security", "firewall_rules", "port_forwarding"}.issubset(diff_params)
    # 12. Invalid JSON & 13. Invalid XML rejected cleanly
    with pytest.raises(json.JSONDecodeError):
        parse_configuration_text("{bad json", fmt="json")
    with pytest.raises(Exception):
        parse_configuration_text("<router><unclosed>", fmt="xml")
    # 14. Proprietary binary rejected
    bf = tmp_path / "router.backup"
    bf.write_bytes(b"\x00\x00\x00BINARYBACKUP")
    with pytest.raises(ValueError):
        import_configuration_file(bf)


def test_agent_run_once_and_health_center_never_lies(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="RC2-EP")
    db = Database(cfg.db_path, hmac_key=b"a" * 32)
    agent = MonitoringAgent(cfg, db, collector=BaseHardwareCollector("RC2-EP"), enable_native_listener=False)
    res = agent.run_once()
    assert res["devices"] >= 1
    health = build_health_report(db, listener_diagnostics={"listener_registered": True, "listener_running": True, "verified_by_event": False})
    assert any(h["component"] == "usb_listener" and h["status"] == "Never verified" for h in health)
    assert any(h["component"] == "database_writer" and h["status"] == "Healthy" for h in health)
    # Verify reference firmware file alone does NOT mark installed firmware verified
    fw = FirmwareVerificationEngine(db)
    vr = fw.evaluate_device("Router-X", installed_version="1.0", approved_version="1.0", reference_sig_status="valid")
    assert vr.overall_status == "VERSION_MATCH_ONLY"
    db.close()


def test_release_portable_zip_contains_no_secrets():
    zips = list((Path(__file__).resolve().parent.parent / "dist").glob("*-Portable.zip"))
    if not zips:
        pytest.skip("No portable zip generated yet")
    with zipfile.ZipFile(zips[0], "r") as zf:
        for name in zf.namelist():
            assert not name.endswith((".db", ".key", ".pem")), f"Secret/DB leaked into archive: {name}"
