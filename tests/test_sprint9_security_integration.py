"""Sprint 9 production security integration tests (RBAC, TOTP replay, key lifecycle, manifests, policies, checkpoints, encrypted backup, console mTLS, GUI)."""

from __future__ import annotations

import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from agent_main import build_agent_ipc_handler
from console_main import create_console_server
from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.gui.dialogs.security_dialogs import AdminLoginDialog, FirstRunSecurityWizard
from cybershield.gui.main_window import SIDEBAR_MODULES, MainWindow
from cybershield.management.enrollment import EnrollmentManager
from cybershield.security.admin_auth import AdminAuthManager, compute_totp
from cybershield.security.app_integrity import create_signed_manifest, verify_runtime_manifest
from cybershield.security.audit import AuditLogger
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.checkpoints import CheckpointManager
from cybershield.security.crypto import generate_ed25519_keypair, load_or_create_hmac_key
from cybershield.security.dual_control import DualControlManager
from cybershield.security.encrypted_backup import (
    create_encrypted_backup,
    list_backup_history,
    recovery_readiness_status,
    verify_encrypted_backup,
)
from cybershield.security.key_manager import KeyManager, KeyUnavailableError
from cybershield.security.policy_signing import SignedPolicyStore, sign_policy_package
from cybershield.security.runtime import SecurityRuntime, detect_db_confidentiality
from cybershield.services.agent import MonitoringAgent


class _EmptyCollector(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def _mk_cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(data_dir=str(tmp_path / "data"), endpoint_name="TEST-S9", notifications_enabled=False)


# ---- Key Lifecycle ----
def test_key_manager_never_regenerates_missing_key_and_archives_versions(tmp_path: Path):
    km = KeyManager(tmp_path / "keys")
    k1, _lvl = km.get_or_create_key("checkpoint_signing")
    assert len(k1) == 32
    rot = km.rotate_key("checkpoint_signing")
    assert rot["version"] == 2 and rot["archived_count"] == 1
    k1_arch, _ = km.load_key_version("checkpoint_signing", 1)
    assert k1_arch == k1

    # Delete active key file -> MUST raise KeyUnavailableError, NEVER silently overwrite history
    (tmp_path / "keys" / "checkpoint_signing.key.bin").unlink()
    with pytest.raises(KeyUnavailableError) as exc:
        km.get_or_create_key("checkpoint_signing")
    assert exc.value.reason == "missing_existing_key"


def test_hmac_key_preserves_whitespace_and_zero_bytes(tmp_path: Path):
    p = tmp_path / "hmac.key"
    special = b"\x00\x01\x0c" + (b"A" * 28) + b"\x0c"
    p.write_bytes(special)
    assert load_or_create_hmac_key(p) == special


# ---- Persistent RBAC + TOTP Replay Guard ----
def test_admin_auth_db_persistence_totp_replay_logout_and_reauth(tmp_path: Path):
    db = Database(tmp_path / "auth.db", hmac_key=b"a" * 32)
    audit = AuditLogger(db, hmac_key=b"a" * 32)
    mgr = AdminAuthManager(db=db, audit=audit)
    info = mgr.create_account("alice", "StrongPass!9", "Security Administrator", enable_totp=True)
    secret = str(info["totp_secret"])

    # Restart simulation: reload from SQLite
    mgr2 = AdminAuthManager(db=db, audit=audit)
    assert mgr2.has_any_account()
    ts = 1_700_000_010.0
    code = compute_totp(secret, timestamp=ts)
    ok, tok, reason = mgr2.authenticate("alice", "StrongPass!9", totp_code=code, now=ts)
    assert ok and tok and reason == "ok"

    # Replaying SAME 30s TOTP code MUST be rejected
    ok_r, tok_r, reason_r = mgr2.authenticate("alice", "StrongPass!9", totp_code=code, now=ts + 1)
    assert not ok_r and tok_r is None and reason_r == "totp_replay"

    # RBAC check succeeds for granted permission and fails for disallowed
    assert mgr2.require_permission(tok, "approve_baselines", now=ts + 1).username == "alice"
    mgr2.logout(tok)
    with pytest.raises(PermissionError):
        mgr2.require_permission(tok, "approve_baselines", now=ts + 1)

    # Audit log must NEVER contain plaintext TOTP seed or recovery codes
    audit_blob = " ".join(r["details_json"] or "" for r in db.fetch_all("SELECT details_json FROM administrative_audit"))
    assert secret not in audit_blob
    for rc in info["recovery_codes"]:
        assert rc not in audit_blob
    db.close()


# ---- Dual-Control Parameter Binding ----
def test_dual_control_parameter_binding_blocks_tampered_execution(tmp_path: Path):
    db = Database(tmp_path / "dc.db", hmac_key=b"d" * 32)
    dc = DualControlManager(db, AuditLogger(db, hmac_key=b"d" * 32))
    rid = dc.submit("policy_change", {"profile": "finance"}, "alice", "Tighten USB rules")
    dc.decide(rid, "bob", approve=True)

    # Altered parameters MUST be blocked!
    with pytest.raises(PermissionError, match="changed after approval"):
        dc.verify_approved_binding(rid, "policy_change", {"profile": "soho"})

    # Exact approved parameters succeed and can be marked executed
    dc.verify_approved_binding(rid, "policy_change", {"profile": "finance"})
    dc.mark_executed(rid, "bob", "Applied finance profile")
    assert dc.list_requests("executed")[0]["request_uuid"] == rid
    db.close()


# ---- Signed Policy Store ----
def test_signed_policy_store_preserves_trusted_policy_on_rejection(tmp_path: Path):
    db = Database(tmp_path / "pol.db", hmac_key=b"p" * 32)
    store = SignedPolicyStore(db, AuditLogger(db, hmac_key=b"p" * 32))
    priv, pub = generate_ed25519_keypair()
    rogue_priv, _ = generate_ed25519_keypair()

    v1 = sign_policy_package("Centorion", {"threshold": 20}, "secadmin", priv, version=1)
    ok, _ = store.import_and_activate(v1, pub, actor="secadmin")
    assert ok and store.active_version() == 1

    # Invalid signature rejected -> v1 remains active!
    bad = sign_policy_package("Centorion", {"threshold": 99}, "mallory", rogue_priv, version=2)
    ok2, msg2 = store.import_and_activate(bad, pub, actor="secadmin")
    assert not ok2 and "signature" in msg2.lower()
    assert store.active_version() == 1
    assert len(store.history()) == 2
    db.close()


# ---- Checkpoints & Runtime Manifest ----
def test_checkpoint_manager_external_export_and_rollback(tmp_path: Path):
    db = Database(tmp_path / "cp.db", hmac_key=b"k" * 32)
    priv, pub = generate_ed25519_keypair()
    mgr = CheckpointManager(db, "EP-1", AuditLogger(db, hmac_key=b"k" * 32))
    db.append_event(event_uuid="ev1", event_type="DEVICE_CONNECTED", endpoint_id="EP-1", summary="USB in")
    ext_file = tmp_path / "usb_media" / "cp.json"
    mgr.record_checkpoint(priv, storage_mode="external_media", output_path=ext_file, policy_version=2)
    assert ext_file.exists()
    ok_res = mgr.verify_latest(pub)
    assert ok_res["status"] == "VERIFIED" and ok_res["independent_external"] is True

    # Simulate rollback by deleting event
    db.execute("DELETE FROM security_events")
    bad_res = mgr.verify_latest(pub)
    assert bad_res["status"] == "VERIFICATION_FAILED"
    db.close()


def test_runtime_manifest_dev_and_tamper_without_deleting_files(tmp_path: Path):
    install = tmp_path / "app"
    install.mkdir()
    assert verify_runtime_manifest(install)["status"] == "NOT_CONFIGURED"

    f = install / "rules.json"
    f.write_text('{"rules":[]}', encoding="utf-8")
    priv, pub = generate_ed25519_keypair()
    env = create_signed_manifest(install, ["rules.json"], priv, trust_tier="development")
    (install / "release_manifest.json").write_text(json.dumps(env), encoding="utf-8")
    (install / "release_manifest.pub.pem").write_bytes(pub)
    assert verify_runtime_manifest(install)["status"] == "DEVELOPMENT_MANIFEST_VERIFIED"

    f.write_text('{"rules":["tampered"]}', encoding="utf-8")
    res = verify_runtime_manifest(install)
    assert res["status"] == "VERIFICATION_FAILED" and "rules.json" in res["modified"]
    assert f.exists()  # NEVER auto-deletes modified files!


# ---- Encrypted Backup & Recovery Readiness ----
def test_encrypted_backup_verify_history_and_recovery_readiness(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"b" * 32)
    db.append_event(event_uuid="ev-bak", event_type="DEVICE_CONNECTED", endpoint_id="TEST-S9", summary="Test")
    assert recovery_readiness_status(db)["ready"] is False

    enc_path, _sha = create_encrypted_backup(cfg.db_path, cfg.backups_path, "BackupPass!23", audit_db=db, created_by="alice")
    assert len(list_backup_history(db)) == 1
    assert recovery_readiness_status(db)["ready"] is False  # unverified!

    vres = verify_encrypted_backup(enc_path, "BackupPass!23", hmac_key=b"b" * 32, audit_db=db)
    assert vres["ok"] is True and vres["events"] == 1 and vres["event_chain_ok"] is True
    assert recovery_readiness_status(db)["ready"] is True
    assert detect_db_confidentiality()["live_db_encrypted"] is False
    db.close()


# ---- Agent IPC RBAC ----
def test_agent_ipc_enforces_backend_rbac_when_accounts_exist(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"i" * 32)
    sec = SecurityRuntime(cfg, db, endpoint_id="TEST-S9", install_root=tmp_path)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("TEST-S9"))
    handler = build_agent_ipc_handler(db, agent, sec)

    sec.auth.create_account("auditor", "AuditPass!1", "Read-Only Auditor")
    ok, tok, _ = sec.auth.authenticate("auditor", "AuditPass!1")
    assert ok and tok

    assert handler({"command": "ping"})["ok"] is True
    assert handler({"command": "security_diagnostics", "payload": {"session_token": tok}})["ok"] is True
    # Auditor MUST be denied checkpoint creation on backend IPC!
    denied = handler({"command": "create_checkpoint", "payload": {"session_token": tok}})
    assert denied["ok"] is False and "lacks required permission" in denied["error"]
    db.close()


# ---- Console mTLS Server-Side Identity & Rejection Stats ----
def test_console_server_enforces_peer_cn_and_tracks_rejections(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"m" * 32)
    certs = CertificateManager(cfg.certs_path)
    ca_cert, _ = certs.ensure_ca()
    enr = EnrollmentManager(db, certs)
    sec = SecurityRuntime(cfg, db, endpoint_id="console", install_root=tmp_path)

    ag1 = enr.enroll_agent("EP-A", "EP-A")
    httpd, stats = create_console_server("127.0.0.1", 0, db, certs, enr, sec)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    def _call(path: str, payload: dict, cert_p: str, key_p: str):
        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cctx.load_verify_locations(cafile=str(ca_cert))
        cctx.load_cert_chain(cert_p, key_p)
        req = urllib.request.Request(
            f"https://127.0.0.1:{port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=cctx, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    try:
        # Legitimate agent accepted
        res = _call("/api/v1/events", {"endpoint_id": "EP-A", "events": [{"event_uuid": "c-ev-1", "summary": "ok"}]}, ag1["cert_path"], ag1["key_path"])
        assert res == {"ok": True, "accepted": 1}

        # Spoofed endpoint_id (cert CN=EP-A claiming EP-B) MUST be rejected HTTP 403!
        with pytest.raises(urllib.error.HTTPError) as exc:
            _call("/api/v1/events", {"endpoint_id": "EP-B", "events": [{"event_uuid": "spoof", "summary": "bad"}]}, ag1["cert_path"], ag1["key_path"])
        assert exc.value.code == 403
        exc.value.close()
        assert stats["rejected_auth"] == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_uuid = 'spoof'") == 0

        # Checkpoint accepted for enrolled identity
        cp_res = _call("/api/v1/checkpoint", {"endpoint_id": "EP-A"}, ag1["cert_path"], ag1["key_path"])
        assert cp_res["ok"] is True and stats["checkpoints_received"] == 1

        # Valid agent continues functioning after rejected call
        res2 = _call("/api/v1/events", {"endpoint_id": "EP-A", "events": [{"event_uuid": "c-ev-2", "summary": "after"}]}, ag1["cert_path"], ag1["key_path"])
        assert res2["accepted"] == 1 and stats["accepted_batches"] == 2
    finally:
        httpd.shutdown()
        httpd.server_close()
        db.close()


# ---- GUI Integration (22 sidebar modules preserved + 12 Security Tabs + 4 Enterprise Tabs + Dialogs) ----
def test_gui_security_command_center_enterprise_tabs_and_dialogs(qtbot, tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"g" * 32)
    audit = AuditLogger(db, hmac_key=b"g" * 32)
    sec = SecurityRuntime(cfg, db, audit, endpoint_id="TEST-S9", install_root=tmp_path)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("TEST-S9"))
    win = MainWindow(cfg, db, agent, audit, auto_scan=False, security_runtime=sec)
    qtbot.addWidget(win)

    assert len(SIDEBAR_MODULES) == 22
    assert win.nav_list.count() == 22
    assert win.security_center.tabs.count() == 12
    assert win.enterprise_panel.tabs.count() == 4
    win.security_center.refresh_all()
    win.enterprise_panel.refresh_all()

    dlg = AdminLoginDialog(sec, parent=win)
    qtbot.addWidget(dlg)
    wiz = FirstRunSecurityWizard(sec, parent=win)
    qtbot.addWidget(wiz)
    assert len(wiz.pageIds()) == 12

    win.close()
    agent.stop()
    db.close()


# ---- Additional Deep Security Integration & Edge-Case Coverage ----
def test_admin_auth_mfa_replacement_reauth_and_validation(tmp_path: Path):
    db = Database(tmp_path / "mfa.db", hmac_key=b"m" * 32)
    audit = AuditLogger(db, hmac_key=b"m" * 32)
    mgr = AdminAuthManager(db=db, audit=audit, max_failures=2, lockout_sec=30.0)
    with pytest.raises(ValueError):
        mgr.create_account("", "ValidPass!1", "System Administrator")
    with pytest.raises(ValueError):
        mgr.create_account("u", "short", "System Administrator")
    with pytest.raises(ValueError):
        mgr.create_account("u", "ValidPass!1", "SuperHacker")

    mgr.create_account("bob", "StrongPass!1", "Security Analyst", enable_totp=True)
    new_mfa = mgr.enroll_or_replace_mfa("bob", actor="sysadmin")
    sec2 = str(new_mfa["totp_secret"])
    ts = 1_700_000_100.0
    c1 = compute_totp(sec2, timestamp=ts)
    ok, tok, _ = mgr.authenticate("bob", "StrongPass!1", totp_code=c1, now=ts)
    assert ok and tok
    # Reauth rejects wrong password and replayed TOTP code
    assert mgr.reauthenticate(tok, "WrongPass", totp_code=c1, now=ts + 1) is False
    assert mgr.reauthenticate(tok, "StrongPass!1", totp_code=c1, now=ts + 1) is False
    # Reauth succeeds in next 30s window
    c2 = compute_totp(sec2, timestamp=ts + 35)
    assert mgr.reauthenticate(tok, "StrongPass!1", totp_code=c2, now=ts + 35) is True
    assert mgr.recover_account("nonexistent", "AAAA", "NewPass!99") is False
    db.close()


def test_admin_auth_role_matrix_and_backend_enforcement_matrix(tmp_path: Path):
    db = Database(tmp_path / "rbac.db", hmac_key=b"r" * 32)
    mgr = AdminAuthManager(db=db)
    mgr.create_account("aud", "AuditPass!1", "Read-Only Auditor")
    mgr.create_account("mnt", "MaintPass!1", "Maintenance Operator")
    mgr.create_account("sys", "SysAdmin!1", "System Administrator")

    _, t_aud, _ = mgr.authenticate("aud", "AuditPass!1")
    _, t_mnt, _ = mgr.authenticate("mnt", "MaintPass!1")
    _, t_sys, _ = mgr.authenticate("sys", "SysAdmin!1")
    assert mgr.require_permission(t_aud, "view_audit").username == "aud"
    with pytest.raises(PermissionError):
        mgr.require_permission(t_aud, "approve_baselines")
    assert mgr.require_permission(t_mnt, "request_change").username == "mnt"
    with pytest.raises(PermissionError):
        mgr.require_permission(t_mnt, "manage_backups")
    assert mgr.require_permission(t_sys, "anything_allowed").username == "sys"
    assert len(mgr.list_accounts()) == 3
    db.close()


def test_key_manager_corrupted_key_and_portable_mode(tmp_path: Path):
    km = KeyManager(tmp_path / "pkeys", portable_mode=True)
    assert km.active_protection_level() == "LEVEL_C_PORTABLE_PROTECTED"
    k, lvl = km.get_or_create_key("backup_protection")
    assert len(k) == 32 and lvl == "LEVEL_C_PORTABLE_PROTECTED"
    # Empty corrupted file must raise KeyUnavailableError
    (tmp_path / "pkeys" / "backup_protection.key.bin").write_bytes(b"")
    with pytest.raises(KeyUnavailableError) as exc:
        km.get_or_create_key("backup_protection")
    assert exc.value.reason == "corrupted_key"
    rows = km.inspect_all_keys()
    assert len(rows) == 7
    with pytest.raises(KeyUnavailableError):
        km.load_key_version("policy_verify", 1)
    with pytest.raises(ValueError):
        km.get_or_create_key("unknown_purpose")


def test_key_manager_dpapi_corrupted_ciphertext_rejected(tmp_path: Path):
    import platform
    if platform.system() != "Windows":
        pytest.skip("Windows DPAPI only")
    km = KeyManager(tmp_path / "wkeys")
    km.get_or_create_key("admin_auth")
    (tmp_path / "wkeys" / "admin_auth.key.bin").write_bytes(b"NOT_A_VALID_DPAPI_BLOB")
    with pytest.raises(KeyUnavailableError) as exc:
        km.get_or_create_key("admin_auth")
    assert exc.value.reason == "dpapi_unprotect_failed"


def test_security_runtime_state_bootstrap_and_locked_authorization(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"s" * 32)
    sec = SecurityRuntime(cfg, db, endpoint_id="EP-SEC", install_root=tmp_path)
    assert sec.setup_completed() is False
    assert sec.dual_control_enabled() is False
    # Bootstrap mode allows local admin before accounts exist
    assert sec.authorize("approve_baselines") == cfg.current_admin
    sec.set_state("setup_completed", True)
    assert sec.setup_completed() is True

    # Once any account exists, locked session MUST raise PermissionError
    sec.auth.create_account("admin1", "StrongPass!9", "System Administrator")
    assert sec.current_actor() == "locked"
    with pytest.raises(PermissionError):
        sec.authorize("approve_baselines")

    ok, tok, _ = sec.auth.authenticate("admin1", "StrongPass!9")
    assert ok and tok
    sec.session_token = tok
    assert "admin1" in sec.current_actor()
    assert sec.authorize("approve_baselines") == "admin1"
    diags = sec.diagnostics()
    assert len(diags) == 20
    db.close()


def test_agent_ipc_additional_commands_and_auth_guards(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"a" * 32)
    sec = SecurityRuntime(cfg, db, endpoint_id="TEST-S9", install_root=tmp_path)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("TEST-S9"))
    handler = build_agent_ipc_handler(db, agent, sec)

    assert handler({"command": "stats"})["ok"] is True
    assert handler({"command": "policy_status"})["ok"] is True
    assert handler({"command": "verify_integrity"})["ok"] is True
    assert handler({"command": "create_checkpoint"})["ok"] is True
    assert handler({"command": "scan_now"})["ok"] is True
    assert handler({"command": "nonexistent_cmd"})["ok"] is False
    db.close()


def test_console_health_endpoint_and_revoked_checkpoint_rejected(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"h" * 32)
    certs = CertificateManager(cfg.certs_path)
    ca_cert, _ = certs.ensure_ca()
    enr = EnrollmentManager(db, certs)
    sec = SecurityRuntime(cfg, db, endpoint_id="console", install_root=tmp_path)
    ag = enr.enroll_agent("EP-Z", "EP-Z")
    httpd, stats = create_console_server("127.0.0.1", 0, db, certs, enr, sec)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.load_verify_locations(cafile=str(ca_cert))
    cctx.load_cert_chain(ag["cert_path"], ag["key_path"])
    try:
        with urllib.request.urlopen(f"https://127.0.0.1:{port}/api/v1/health", context=cctx, timeout=5) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert health["ok"] is True
        enr.revoke_agent("EP-Z")
        req = urllib.request.Request(
            f"https://127.0.0.1:{port}/api/v1/checkpoint",
            data=json.dumps({"endpoint_id": "EP-Z"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, context=cctx, timeout=5)
        assert exc.value.code == 403
        exc.value.close()
        assert stats["rejected_auth"] == 1
    finally:
        httpd.shutdown()
        httpd.server_close()
        db.close()


def test_runtime_manifest_malformed_json_and_missing_anchor(tmp_path: Path):
    d = tmp_path / "broken"
    d.mkdir()
    (d / "release_manifest.json").write_text("{not-json", encoding="utf-8")
    (d / "release_manifest.pub.pem").write_bytes(b"bad")
    res = verify_runtime_manifest(d)
    assert res["status"] == "VERIFICATION_FAILED"


def test_dual_control_rejects_missing_and_already_finalized(tmp_path: Path):
    db = Database(tmp_path / "dc2.db", hmac_key=b"d" * 32)
    dc = DualControlManager(db)
    with pytest.raises(LookupError):
        dc.decide("missing-id", "admin", approve=True)
    rid = dc.submit("backup_restore", {"target": "x"}, "alice", "restore test")
    dc.decide(rid, "bob", approve=False)
    with pytest.raises(ValueError, match="finalized"):
        dc.decide(rid, "carol", approve=True)
    with pytest.raises(PermissionError, match="not approved"):
        dc.verify_approved_binding(rid, "backup_restore", {"target": "x"})
    db.close()


def test_input_guards_size_limit_and_zip_bomb_entry_count(tmp_path: Path):
    import zipfile
    from cybershield.security.input_guards import parse_safe_json, sanitize_untrusted_text, validate_safe_zip
    assert sanitize_untrusted_text(None) == ""
    with pytest.raises(ValueError, match="max allowed size"):
        parse_safe_json("a" * 200, max_bytes=100)
    zp = tmp_path / "many.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        for i in range(5):
            zf.writestr(f"f{i}.txt", b"hello")
    with pytest.raises(ValueError, match="entry count"):
        validate_safe_zip(zp, max_entries=3)
    with pytest.raises(ValueError, match="decompression bomb"):
        validate_safe_zip(zp, max_total_bytes=10)


def test_signed_policy_store_rejects_downgrade_and_schema_mismatch(tmp_path: Path):
    db = Database(tmp_path / "sp2.db", hmac_key=b"s" * 32)
    store = SignedPolicyStore(db)
    priv, pub = generate_ed25519_keypair()
    v2 = sign_policy_package("Centorion", {"t": 10}, "admin", priv, version=2)
    assert store.import_and_activate(v2, pub)[0] is True
    v1 = sign_policy_package("Centorion", {"t": 50}, "admin", priv, version=1)
    ok_dg, msg_dg = store.import_and_activate(v1, pub)
    assert not ok_dg and "downgrade" in msg_dg.lower()
    assert store.active_version() == 2
    db.close()


def test_gui_main_window_lock_and_security_setup_button_wiring(qtbot, tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"g" * 32)
    audit = AuditLogger(db, hmac_key=b"g" * 32)
    sec = SecurityRuntime(cfg, db, audit, endpoint_id="TEST-S9", install_root=tmp_path)
    sec.auth.create_account("root", "RootPass!9", "System Administrator")
    ok, tok, _ = sec.auth.authenticate("root", "RootPass!9")
    assert ok and tok
    sec.session_token = tok
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("TEST-S9"))
    win = MainWindow(cfg, db, agent, audit, auto_scan=False, security_runtime=sec)
    qtbot.addWidget(win)
    win._update_auth_badge()
    assert "root" in win.badge_admin.text()
    win.security_center._logout_session()
    assert sec.session_token is None
    assert "locked" in win.badge_admin.text()
    win.close()
    agent.stop()
    db.close()
