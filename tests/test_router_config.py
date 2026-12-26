"""Router configuration import, secret redaction, normalization, and diff tests."""

import json
from pathlib import Path

import pytest

from cybershield.database.connection import Database
from cybershield.infrastructure.configuration_diff import diff_configurations
from cybershield.infrastructure.configuration_importer import import_configuration_file
from cybershield.infrastructure.router_manager import InfrastructureManager
from cybershield.security.audit import AuditLogger


def test_router_config_redaction_dynamic_stripping_and_diff(tmp_path: Path):
    db = Database(tmp_path / "rt.db", hmac_key=b"r" * 32)
    audit = AuditLogger(db, hmac_key=b"r" * 32)
    mgr = InfrastructureManager(db, audit=audit)
    router_id = mgr.register_asset("Office Router 01", asset_type="router", management_ip="192.168.1.1")

    baseline_cfg = {
        "uptime": "12 days 4:10:00",
        "rx_bytes": 1000,
        "dns_servers": ["192.168.1.10"],
        "remote_admin": False,
        "admin_accounts": ["netadmin"],
        "wifi_password": "SUPER_SECRET_PASSWORD_123",
        "firewall_rules": ["allow-lan", "deny-wan-mgmt"],
    }
    p_base = tmp_path / "base.json"
    p_base.write_text(json.dumps(baseline_cfg), encoding="utf-8")
    res_b = mgr.import_config(router_id, file_path=p_base, set_as_baseline=True, approved_by="netadmin")
    assert res_b["version"] == 1

    # Ensure secret was redacted before persisting to SQLite
    stored = db.fetch_one("SELECT normalized_json, raw_redacted FROM infrastructure_configurations WHERE config_uuid = ?", (res_b["config_uuid"],))
    assert "SUPER_SECRET_PASSWORD_123" not in stored["normalized_json"]
    assert "SUPER_SECRET_PASSWORD_123" not in stored["raw_redacted"]
    assert "[REDACTED]" in stored["normalized_json"]

    # Same config except volatile uptime/counters -> ZERO diffs
    same_cfg = dict(baseline_cfg, uptime="99 days 1:00:00", rx_bytes=999999)
    assert diff_configurations(baseline_cfg, same_cfg) == []

    # Modified DNS, remote_admin, new admin, reordered firewall rules
    current_cfg = dict(
        baseline_cfg,
        dns_servers=["198.51.100.53"],
        remote_admin=True,
        admin_accounts=["netadmin", "rogue_admin"],
        firewall_rules=["deny-wan-mgmt", "allow-lan"],
    )
    p_cur = tmp_path / "cur.json"
    p_cur.write_text(json.dumps(current_cfg), encoding="utf-8")
    res_c = mgr.import_config(router_id, file_path=p_cur, set_as_baseline=False)
    assert res_c["diff_count"] == 4
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_alerts") == 1
    db.close()


def test_router_config_xml_text_and_binary_rejection(tmp_path: Path):
    xml_p = tmp_path / "cfg.xml"
    xml_p.write_text("<router><dns>1.1.1.1</dns><password>topsecret</password></router>", encoding="utf-8")
    parsed, raw, fmt = import_configuration_file(xml_p)
    assert fmt == "xml"
    assert parsed["router"]["password"] == "[REDACTED]"
    assert "topsecret" not in raw

    txt_p = tmp_path / "cfg.txt"
    txt_p.write_text("ip name-server 8.8.8.8\nusername admin secret mypass123\n", encoding="utf-8")
    parsed_t, raw_t, fmt_t = import_configuration_file(txt_p)
    assert fmt_t == "text"
    assert "mypass123" not in raw_t
    assert "admin" in parsed_t["admin_accounts"]

    bin_p = tmp_path / "proprietary.bin"
    bin_p.write_bytes(b"\x1f\x8b\x08\x00ENCRYPTED_VENDOR_BACKUP")
    with pytest.raises(ValueError, match="Unsupported proprietary"):
        import_configuration_file(bin_p)
