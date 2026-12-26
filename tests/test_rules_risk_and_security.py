"""Rules engine (52 rules), risk assessment, security primitives, OUI, and mTLS enrollment tests."""

from pathlib import Path

import pytest

from cybershield.database.connection import Database
from cybershield.intelligence.anomaly_engine import AnomalyEngine
from cybershield.intelligence.risk_engine import RiskEngine
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.management.enrollment import EnrollmentManager
from cybershield.models.schemas import ObservationEvent
from cybershield.network.vendor_lookup import VendorLookup
from cybershield.security.authentication import hash_password, verify_password
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.validation import validate_safe_path


def test_52_default_rules_and_evaluation(tmp_path: Path):
    db = Database(tmp_path / "rules.db")
    re_eng = RuleEngine(db)
    rules = re_eng.list_rules()
    assert len(rules) == 72  # 52 original rules preserved + 20 Sprint 2 rules
    ids = {r.rule_id for r in rules}
    assert "HW001" in ids and "SYS008" in ids and "SYS015" in ids

    ev = ObservationEvent(
        event_type="DEVICE_CONNECTED",
        asset_name="USB Rubber Keyboard",
        details={"category": "usb_keyboard", "bus_type": "USB", "approval_status": "unreviewed"},
    )
    alerts = re_eng.evaluate_event(ev)
    rule_ids = {a.rule_id for a in alerts}
    assert "HW003" in rule_ids
    assert "HW002" in rule_ids

    # Cooldown prevents duplicate firing immediately
    assert re_eng.evaluate_event(ev) == []
    db.close()


def test_risk_engine_deduplication_and_confidence_separation():
    eng = RiskEngine()
    res = eng.assess([
        {"rule_id": "FW002", "risk_weight": 85, "confidence": 0.3},
        {"rule_id": "FW002", "risk_weight": 85, "confidence": 0.3},  # duplicate must NOT inflate
        {"rule_id": "HW003", "risk_weight": 40, "confidence": 0.4},
    ], persist=False)
    assert res.score == 95
    assert res.severity == "Critical"
    assert res.requires_verification is True
    assert res.confidence < 0.5


def test_password_hashing_oui_path_validation_and_mtls_enrollment(tmp_path: Path):
    h = hash_password("Centorion#2026")
    assert verify_password("Centorion#2026", h)
    assert not verify_password("wrong", h)

    vl = VendorLookup()
    assert "TP-Link" in (vl.lookup("14:CC:20:01:02:03") or "")
    assert vl.lookup("INVALID") is None

    with pytest.raises(ValueError):
        validate_safe_path(tmp_path.parent / "escape.txt", allowed_base=tmp_path)

    db = Database(tmp_path / "mgmt.db", hmac_key=b"m" * 32)
    certs = CertificateManager(tmp_path / "certs")
    em = EnrollmentManager(db, certs)
    info = em.enroll_agent("ACCOUNTS-PC", "ACCOUNTS-PC")
    assert Path(info["cert_path"]).exists()
    assert em.ingest_event_batch("ACCOUNTS-PC", [{"event_uuid": "e1", "summary": "Hello"}]) == 1
    assert em.ingest_event_batch("ACCOUNTS-PC", [{"event_uuid": "e1", "summary": "Dup"}]) == 0

    em.revoke_agent("ACCOUNTS-PC")
    with pytest.raises(PermissionError):
        em.ingest_event_batch("ACCOUNTS-PC", [{"event_uuid": "e2", "summary": "Blocked"}])

    anom = AnomalyEngine(db).analyze(window_days=30)
    assert anom["sufficient_evidence"] is False
    db.close()
