"""Sprint 8 defensive security hardening test suite."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from cybershield.database.connection import Database
from cybershield.security.admin_auth import AdminAuthManager, compute_totp, verify_totp
from cybershield.security.app_integrity import create_signed_manifest, verify_application_integrity
from cybershield.security.audit import AuditLogger
from cybershield.security.checkpoints import create_evidence_checkpoint, verify_checkpoint_against_db
from cybershield.security.crypto import generate_ed25519_keypair
from cybershield.security.dual_control import DualControlManager
from cybershield.security.encrypted_backup import create_encrypted_backup, restore_encrypted_backup
from cybershield.security.input_guards import parse_safe_json, sanitize_untrusted_text, validate_safe_zip
from cybershield.security.key_manager import KEY_PURPOSES, LEVEL_A, KeyManager
from cybershield.security.policy_signing import sign_policy_package, verify_policy_package
from cybershield.security.self_diagnostics import build_security_self_diagnostics


def test_key_manager_purpose_separation_rotation_and_no_silent_downgrade(tmp_path: Path):
    km = KeyManager(tmp_path / "keys")
    k1, lvl1 = km.get_or_create_key("checkpoint_signing")
    k2, lvl2 = km.get_or_create_key("checkpoint_signing")
    k_other, _ = km.get_or_create_key("backup_protection")
    assert k1 == k2 and k1 != k_other and lvl1 == lvl2
    assert len(KEY_PURPOSES) == 7

    rot = km.rotate_key("checkpoint_signing")
    assert rot["version"] == 2
    assert "active_level" in km.status_summary()

    # Simulate an existing LEVEL_A hardware-backed key -> refusing silent downgrade
    meta = json.loads((tmp_path / "keys" / "key_registry.json").read_text(encoding="utf-8"))
    meta["endpoint_auth"] = {"level": LEVEL_A, "version": 1}
    (tmp_path / "keys" / "key_registry.json").write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(RuntimeError, match="silent downgrade"):
        km.get_or_create_key("endpoint_auth")


def test_application_integrity_manifest_and_tamper_detection(tmp_path: Path):
    priv, pub = generate_ed25519_keypair()
    f1 = tmp_path / "rules.json"
    f1.write_text('{"ok":true}', encoding="utf-8")
    f2 = tmp_path / "config.json"
    f2.write_text('{"mode":"ro"}', encoding="utf-8")

    env = create_signed_manifest(tmp_path, ["rules.json", "config.json"], priv, trust_tier="production")
    ok_res = verify_application_integrity(tmp_path, env, pub)
    assert ok_res["status"] == "VERIFIED" and ok_res["checked_files"] == 2
    assert ok_res["publisher_authenticated"] is True

    dev_env = create_signed_manifest(tmp_path, ["rules.json", "config.json"], priv, trust_tier="development")
    dev_res = verify_application_integrity(tmp_path, dev_env, pub)
    assert dev_res["status"] == "DEVELOPMENT_MANIFEST_VERIFIED" and dev_res["publisher_authenticated"] is False

    # Modify file -> VERIFICATION_FAILED (does NOT delete file!)
    f1.write_text('{"tampered":true}', encoding="utf-8")
    bad_mod = verify_application_integrity(tmp_path, env, pub)
    assert bad_mod["status"] == "VERIFICATION_FAILED" and "rules.json" in bad_mod["modified"]
    assert f1.exists()

    # Remove file -> flagged in missing
    f2.unlink()
    bad_miss = verify_application_integrity(tmp_path, env, pub)
    assert "config.json" in bad_miss["missing"]

    # Wrong trust anchor -> rejected
    _p2, pub2 = generate_ed25519_keypair()
    assert verify_application_integrity(tmp_path, env, pub2)["status"] == "VERIFICATION_FAILED"


def test_admin_auth_totp_lockout_session_expiry_and_recovery():
    mgr = AdminAuthManager(max_failures=2, lockout_sec=60.0, session_ttl_sec=10.0)
    info = mgr.create_account("alice", "StrongPass!123", "Security Administrator", enable_totp=True)
    secret = str(info["totp_secret"])
    code = compute_totp(secret, timestamp=1_700_000_000.0)
    assert verify_totp(secret, code, timestamp=1_700_000_000.0) is True

    ok, tok, _ = mgr.authenticate("alice", "StrongPass!123", totp_code=code, now=1_700_000_000.0)
    assert ok and tok is not None
    acc = mgr.validate_session(tok, now=1_700_000_005.0)
    assert acc is not None and acc.has_permission("sign_policies") and not acc.has_permission("arbitrary_exec")
    # Session expired
    assert mgr.validate_session(tok, now=1_700_000_020.0) is None

    # Rate limit lockout after 2 failed logins
    assert mgr.authenticate("alice", "wrong", now=1_700_000_030.0)[2] == "invalid_credentials"
    assert mgr.authenticate("alice", "wrong", now=1_700_000_031.0)[2] == "invalid_credentials"
    assert mgr.authenticate("alice", "StrongPass!123", totp_code=code, now=1_700_000_032.0)[2] == "account_locked"

    # One-time recovery code resets password & clears lockout, cannot be reused
    rec_code = info["recovery_codes"][0]  # type: ignore[index]
    assert mgr.recover_account("alice", rec_code, "NewStrong!456") is True
    assert mgr.recover_account("alice", rec_code, "Reuse!789") is False


def test_dual_control_blocks_self_approval_and_expiry(tmp_path: Path):
    db = Database(tmp_path / "dc.db", hmac_key=b"d" * 32)
    audit = AuditLogger(db, hmac_key=b"d" * 32)
    dc = DualControlManager(db, audit=audit)
    req = dc.submit("baseline_replace", {"asset": "ROUTER-1"}, requester="admin_a", justification="Upgrade")
    with pytest.raises(PermissionError, match="Self-approval forbidden"):
        dc.decide(req, approver="admin_a", approve=True)
    res = dc.decide(req, approver="admin_b", approve=True)
    assert res["status"] == "approved"
    assert audit.verify_chain()[0] is True

    exp_req = dc.submit("policy_change", {}, requester="a", justification="old", expires_at="2020-01-01T00:00:00Z")
    with pytest.raises(ValueError, match="expired"):
        dc.decide(exp_req, approver="b", approve=True)
    db.close()


def test_signed_policy_package_and_downgrade_rejection():
    priv, pub = generate_ed25519_keypair()
    env = sign_policy_package("Centorion Consultancies", {"threshold": 20}, "sec-admin", priv, version=2)
    ok, _msg, pkg = verify_policy_package(env, pub, min_version=2)
    assert ok and pkg is not None and pkg["version"] == 2
    assert verify_policy_package(env, pub, min_version=3)[0] is False
    env["package"]["content"]["threshold"] = 99
    assert verify_policy_package(env, pub)[0] is False


def test_evidence_checkpoint_detects_event_rollback(tmp_path: Path):
    priv, pub = generate_ed25519_keypair()
    db = Database(tmp_path / "cp.db", hmac_key=b"c" * 32)
    for i in range(5):
        db.append_event(f"e-{i}", "DEVICE_OBSERVED", "EP1", "obs")
    cp = create_evidence_checkpoint(db, "EP1", priv, seq=1, output_path=tmp_path / "cp1.json")
    assert verify_checkpoint_against_db(db, cp, pub)["status"] == "VERIFIED"

    # Simulate rollback by deleting 2 events -> MUST detect discrepancy
    db.execute("DELETE FROM security_events WHERE event_uuid IN ('e-3','e-4')")
    rolled = verify_checkpoint_against_db(db, cp, pub)
    assert rolled["status"] == "VERIFICATION_FAILED" and "rollback" in rolled["reason"].lower()
    db.close()


def test_encrypted_backup_aes256gcm_roundtrip_and_wrong_key(tmp_path: Path):
    db_p = tmp_path / "orig.db"
    db = Database(db_p)
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('E1', 'H1', '2026-01-01T00:00:00Z')")
    db.close()

    enc_p, _sha = create_encrypted_backup(db_p, tmp_path / "baks", "StrongBackup#2026")
    assert enc_p.exists() and enc_p.suffix == ".enc"

    with pytest.raises(InvalidTag):
        restore_encrypted_backup(enc_p, tmp_path / "bad.db", "WrongPassphrase!")

    restored = tmp_path / "ok.db"
    restore_encrypted_backup(enc_p, restored, "StrongBackup#2026")
    db2 = Database(restored)
    assert db2.fetch_scalar("SELECT COUNT(*) FROM endpoints") == 1
    db2.close()


def test_untrusted_input_guards_and_self_diagnostics(tmp_path: Path):
    assert sanitize_untrusted_text("abc\x00\x07def\nok") == "abcdef\nok"
    nested = "[" * 25 + "1" + "]" * 25
    with pytest.raises(ValueError, match="nesting depth"):
        parse_safe_json(nested, max_depth=10)

    bad_zip = tmp_path / "trav.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../evil.txt", b"x")
    with pytest.raises(ValueError, match="Unsafe ZIP"):
        validate_safe_zip(bad_zip)

    db = Database(tmp_path / "diag.db", hmac_key=b"s" * 32)
    km = KeyManager(tmp_path / "km")
    rows = build_security_self_diagnostics(db, key_manager=km)
    assert len(rows) == 20
    assert next(r for r in rows if r["control"] == "publisher_signature")["status"] == "NOT_CONFIGURED"
    assert next(r for r in rows if r["control"] == "tpm_availability")["status"] == "UNAVAILABLE"
    db.close()
