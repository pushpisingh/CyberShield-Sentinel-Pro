"""Trusted Hardware Baseline Engine tests."""

from pathlib import Path

import pytest

from cybershield.database.connection import Database
from cybershield.integrity.baseline_comparison import compare_hardware_to_baseline, compare_two_baselines
from cybershield.integrity.baseline_manager import BaselineManager
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import generate_ed25519_keypair


def test_baseline_approval_signing_tamper_detection_and_restore(tmp_path: Path):
    hmac_key = b"h" * 32
    priv, pub = generate_ed25519_keypair()
    db = Database(tmp_path / "base.db", hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    mgr = BaselineManager(db, audit=audit, signing_private_pem=priv, signing_public_pem=pub)

    with pytest.raises(ValueError):
        mgr.create_and_approve_baseline("PC-1", approved_by="")

    hw_v1 = [{"device_uuid": "d1", "name": "RAM 8GB", "hardware_class": "ram", "serial_number": "R1"}]
    b1 = mgr.create_and_approve_baseline("PC-1", approved_by="sec-admin", hardware_inventory=hw_v1)
    assert b1.version == 1
    ok, msg = mgr.verify_baseline_integrity(b1.baseline_uuid)
    assert ok and "Ed25519" in msg

    hw_v2 = hw_v1 + [{"device_uuid": "d2", "name": "New USB KB", "hardware_class": "usb_keyboard", "serial_number": "K1"}]
    b2 = mgr.create_and_approve_baseline("PC-1", approved_by="sec-admin", hardware_inventory=hw_v2)
    assert b2.version == 2
    assert mgr.get_active_baseline("PC-1")["baseline_uuid"] == b2.baseline_uuid

    # Compare v1 vs v2
    diff = compare_two_baselines(mgr.get_baseline(b1.baseline_uuid), mgr.get_baseline(b2.baseline_uuid))
    assert diff["counts"]["added"] == 1
    assert diff["counts"]["unchanged"] == 1

    # Maintenance exception classification
    maint_diff = compare_hardware_to_baseline(hw_v1, hw_v2, maintenance_uuids={"d2"})
    assert maint_diff["counts"]["expected_maintenance"] == 1
    assert not maint_diff["has_unapproved_changes"]

    # Restore v1
    assert mgr.restore_baseline(b1.baseline_uuid, actor="sec-admin")
    assert mgr.get_active_baseline("PC-1")["baseline_uuid"] == b1.baseline_uuid

    # Tamper outside authorized workflow -> verification MUST fail
    db.execute("UPDATE trusted_baselines SET hardware_inventory_json = '[]' WHERE baseline_uuid = ?", (b1.baseline_uuid,))
    ok_after, _ = mgr.verify_baseline_integrity(b1.baseline_uuid)
    assert not ok_after

    audit_ok, n, err = audit.verify_chain()
    assert audit_ok and n == 3, err
    db.close()
