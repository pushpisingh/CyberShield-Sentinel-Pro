"""Sprint 2 tests: 72 rules, Hardware Integrity Matrix, 3-axis trust, attachments, notifications, CSV safety, IPC replay."""

from pathlib import Path

import pytest

from cybershield.database.connection import Database
from cybershield.integrity.hardware_matrix import build_hardware_integrity_matrix, compute_asset_trust_assessment
from cybershield.integrity.physical_inspection import PhysicalInspectionManager
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.reports.generator import ReportGenerator
from cybershield.security.authentication import generate_ipc_token
from cybershield.services.local_ipc import LocalIPCServer
from cybershield.services.notifications import NotificationManager
import json, socket, time


def test_72_rules_loaded_without_duplicates(tmp_path: Path):
    db = Database(tmp_path / "r72.db")
    rules = RuleEngine(db).list_rules()
    assert len(rules) == 72
    assert len({r.rule_id for r in rules}) == 72
    db.close()


def test_hardware_integrity_matrix_and_3_axis_trust():
    approved = [
        {"device_uuid": "mb1", "name": "Board", "hardware_class": "motherboard", "serial_number": "MB-1"},
        {"device_uuid": "ram1", "name": "RAM 8GB", "hardware_class": "ram", "serial_number": "R1"},
    ]
    current = [
        {"device_uuid": "mb1", "name": "Board", "hardware_class": "motherboard", "serial_number": "MB-1"},
        {"device_uuid": "ram2", "name": "RAM 8GB", "hardware_class": "ram", "serial_number": "R2"},
    ]
    matrix = build_hardware_integrity_matrix(approved, current)
    by_key = {m["key"]: m for m in matrix}
    assert by_key["motherboard"]["difference_type"] == "UNCHANGED"
    assert by_key["ram"]["difference_type"] == "REPLACED"
    assert by_key["tpm"]["difference_type"] == "UNAVAILABLE"

    trust = compute_asset_trust_assessment(
        "Office Router 01",
        parameters=[
            {"parameter": "Identity", "status": "Matched", "confidence": 0.9},
            {"parameter": "DNS", "status": "Modified", "confidence": 0.9},
            {"parameter": "Firmware Authenticity", "status": "Unverified", "confidence": 0.0},
        ],
        risk_score=65,
    )
    assert trust["risk_severity"] == "High"
    assert trust["coverage_percent"] == 67
    assert "DNS" in trust["recommended_action"]


def test_inspection_attachment_validation_and_notifications(tmp_path: Path):
    db = Database(tmp_path / "insp.db")
    mgr = PhysicalInspectionManager(db)
    iid = mgr.create_inspection("ASSET-01", seal_number="SEAL-999", inspector_name="alice")

    good_img = tmp_path / "seal.png"
    good_img.write_bytes(b"\x89PNG\r\n\x1a\nFAKE_PNG")
    ev_id = mgr.attach_evidence(iid, good_img, "Seal photo", storage_dir=tmp_path / "vault")
    assert ev_id
    assert len(list((tmp_path / "vault").glob("*.png"))) == 1

    bad_exe = tmp_path / "evil.exe"
    bad_exe.write_bytes(b"MZ")
    with pytest.raises(ValueError, match="Disallowed attachment"):
        mgr.attach_evidence(iid, bad_exe, "Bad file")

    notifs = NotificationManager(db, cooldown_sec=60)
    assert notifs.notify("HIGH ALERT", "Unknown USB", severity="High", send_os_toast=False) is not None
    assert notifs.notify("HIGH ALERT", "Unknown USB", severity="High", send_os_toast=False) is None  # cooldown
    assert len(notifs.list_notifications()) == 1
    db.close()


def test_csv_formula_injection_mitigation_and_ipc_replay_protection(tmp_path: Path):
    db = Database(tmp_path / "sec.db")
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('ep', 'ep', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, first_observed, last_observed) VALUES ('d1', 'ep', '=CMD|\"/C calc\"!A0', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    csv_out = ReportGenerator(db, tmp_path / "rep").generate("hardware_inventory", fmt="csv")
    assert "'=CMD" in csv_out.read_text(encoding="utf-8")
    db.close()

    token = generate_ipc_token()
    srv = LocalIPCServer("127.0.0.1", 0, token, lambda msg: {"ok": True})
    srv.start()
    try:
        def _send(payload):
            with socket.create_connection(("127.0.0.1", srv.port), timeout=3) as s:
                s.sendall(json.dumps(payload).encode())
                return json.loads(s.recv(4096).decode())

        req = {"token": token, "command": "ping", "ts": time.time(), "nonce": "unique-nonce-1"}
        assert _send(req)["ok"] is True
        # Replaying identical nonce must be rejected
        assert _send(req)["error"] == "replay_or_expired_request"
        # Expired timestamp must be rejected
        stale = {"token": token, "command": "ping", "ts": time.time() - 600, "nonce": "unique-nonce-2"}
        assert _send(stale)["error"] == "replay_or_expired_request"
    finally:
        srv.stop()
