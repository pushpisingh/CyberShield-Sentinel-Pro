"""Final Sprint 4 targeted tests hitting remaining untested branches (total suite >= 62 tests)."""

from pathlib import Path

from cybershield.database.connection import Database
from cybershield.infrastructure.configuration_importer import parse_configuration_text
from cybershield.infrastructure.connectors import ConnectorRegistry
from cybershield.integrity.baseline_comparison import compare_hardware_to_baseline
from cybershield.services.notifications import NotificationManager
from cybershield.integrity.coverage_matrix import compute_coverage_matrix


def test_plaintext_router_config_parses_all_sections():
    raw = (
        "! comment line\n"
        "ip name-server 1.1.1.1\n"
        "username netops secret S1\n"
        "ssid CorpGuest\n"
        "ip nat inside source static tcp 10.0.0.2 80 203.0.113.2 80\n"
        "access-list 101 permit ip any any\n"
        "vlan 20\n"
        "ntp_server=pool.ntp.org\n"
        "hostname: GW-CORE\n"
    )
    parsed, safe, fmt = parse_configuration_text(raw, fmt="text")
    assert fmt == "text"
    assert "dns_servers" in parsed and "admin_accounts" in parsed and "vlans" in parsed
    assert "port_forwarding" in parsed and "firewall_rules" in parsed
    assert "S1" not in safe


def test_baseline_comparison_detects_modified_and_removed():
    base = [
        {"device_uuid": "a", "name": "SSD-1", "hardware_class": "storage", "serial_number": "S1", "firmware_version": "1.0"},
        {"device_uuid": "b", "name": "RAM-2", "hardware_class": "ram", "serial_number": "R2"},
    ]
    curr = [
        {"device_uuid": "a", "name": "SSD-1", "hardware_class": "storage", "serial_number": "S1", "firmware_version": "2.0"},
    ]
    res = compare_hardware_to_baseline(base, curr)
    assert res["counts"]["modified"] == 1
    assert res["counts"]["removed"] == 1
    assert res["has_unapproved_changes"] is True


def test_connectors_offline_ready_and_driver_unavailable(tmp_path: Path):
    db = Database(tmp_path / "cn.db")
    db.execute("INSERT INTO managed_infrastructure (infra_uuid, name, created_at) VALUES ('r1', 'R1', '2026-01-01T00:00:00Z')")
    reg = ConnectorRegistry(db)
    c_off = reg.register_connector("r1", "offline_import", enabled=True)
    assert reg.fetch_snapshot_read_only(c_off)["status"] == "OFFLINE_IMPORT_SUPPORTED"
    c_live = reg.register_connector("r1", "netconf", management_address="192.168.1.1", credential_ref="v:ro", enabled=True)
    assert reg.fetch_snapshot_read_only(c_live)["status"] in ("DEPENDENCY_UNAVAILABLE", "LIVE_COLLECTION_NOT_IMPLEMENTED")
    assert len(reg.list_connectors("r1")) == 2
    assert len(reg.list_connectors()) == 2
    db.close()


def test_notification_quiet_hours_and_acknowledge(tmp_path: Path):
    db = Database(tmp_path / "nt.db")
    nm = NotificationManager(db, cooldown_sec=0, quiet_hours=(0, 24))
    assert nm._in_quiet_hours() is True
    nid = nm.notify("T1", "B1", send_os_toast=True)
    assert nid is not None
    nm.acknowledge(nid)
    assert nm.list_notifications()[0]["acknowledged"] == 1
    db.close()


def test_coverage_matrix_full_verified_only_when_all_domains_present():
    from cybershield.integrity.coverage_matrix import REQUIRED_COVERAGE_DOMAINS
    full = {d: "Verified" for d in REQUIRED_COVERAGE_DOMAINS}
    res = compute_coverage_matrix(full, risk_score=0, evidence_confidence=0.95)
    assert res["can_claim_fully_verified"] is True
    assert res["verification_coverage"] == 1.0
