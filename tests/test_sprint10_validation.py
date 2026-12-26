"""Sprint 10 validation tests: schema migrations, 15-action authorization matrix, disaster recovery, Command Center & Enterprise GUI callbacks."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path

import pytest
from PySide6.QtWidgets import QFileDialog, QInputDialog, QMessageBox

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.database.schema import SCHEMA_SQL
from cybershield.gui.dialogs.security_dialogs import AdminLoginDialog, FirstRunSecurityWizard
from cybershield.gui.main_window import MainWindow
from cybershield.management.enrollment import EnrollmentManager
from cybershield.security.admin_auth import compute_totp
from cybershield.security.audit import AuditLogger
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.crypto import compute_sha256, generate_ed25519_keypair, sign_payload, canonical_json
from cybershield.security.encrypted_backup import (
    create_encrypted_backup,
    recovery_readiness_status,
    restore_encrypted_backup,
    verify_encrypted_backup,
)
from cybershield.security.key_manager import KeyManager, KeyUnavailableError
from cybershield.security.offline_updater import verify_offline_update_package
from cybershield.security.policy_signing import sign_policy_package
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent


class _EmptyCollector(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["stub"])


def _mk_cfg(tmp_path: Path) -> AppConfig:
    return AppConfig(data_dir=str(tmp_path / "data"), endpoint_name="S10-HOST", notifications_enabled=False)


# ---- Database Schema & Migration Reconciliation ----
def test_schema_v1_to_v3_and_sprint8_dual_control_upgrade(tmp_path: Path):
    p1 = tmp_path / "v1.db"
    con = sqlite3.connect(str(p1))
    con.executescript(SCHEMA_SQL)
    con.execute("INSERT INTO database_migrations (version, description, applied_at) VALUES (1, 'v1', '2026-01-01T00:00:00Z')")
    con.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('LEG', 'LEG-HOST', '2026-01-01T00:00:00Z')")
    con.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed, connected) VALUES ('hw-leg', 'LEG', 'Legacy Keyboard', 'usb_keyboard', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)")
    con.commit()
    con.close()

    db = Database(p1, hmac_key=b"1" * 32)
    try:
        assert db.fetch_scalar("SELECT MAX(version) FROM database_migrations") == 3
        assert db.fetch_scalar("SELECT COUNT(*) FROM endpoints WHERE endpoint_id='LEG'") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices WHERE device_uuid='hw-leg'") == 1
        # Idempotent re-run
        db.initialize()
        assert db.fetch_scalar("SELECT MAX(version) FROM database_migrations") == 3
    finally:
        db.close()

    p2 = tmp_path / "s8.db"
    con2 = sqlite3.connect(str(p2))
    con2.executescript(SCHEMA_SQL)
    con2.execute("INSERT INTO database_migrations (version, description, applied_at) VALUES (2, 'v2', '2026-01-01T00:00:00Z')")
    con2.execute("CREATE TABLE dual_control_requests (request_uuid TEXT PRIMARY KEY, operation TEXT NOT NULL, changes_json TEXT NOT NULL, requester TEXT NOT NULL, approver TEXT, justification TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', requested_at TEXT NOT NULL, decided_at TEXT, expires_at TEXT NOT NULL)")
    con2.execute("INSERT INTO dual_control_requests VALUES ('r-leg', 'policy_change', '{}', 'alice', NULL, 'keep', 'pending', '2026-01-01T00:00:00Z', NULL, '2099-01-01T00:00:00Z')")
    con2.commit()
    con2.close()

    db2 = Database(p2, hmac_key=b"2" * 32)
    try:
        cols = {r[1] for r in db2.fetch_all("PRAGMA table_info(dual_control_requests)")}
        assert {"payload_sha256", "execution_result", "executed_at"}.issubset(cols)
        assert db2.fetch_scalar("SELECT COUNT(*) FROM dual_control_requests WHERE request_uuid='r-leg'") == 1
    finally:
        db2.close()


# ---- Complete 15-Operation Authorization Enforcement Matrix ----
def test_authorization_matrix_enforces_backend_roles(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"a" * 32)
    try:
        sec = SecurityRuntime(cfg, db, endpoint_id="S10-HOST", install_root=tmp_path)
        sec.auth.create_account("sys", "SysPass!12", "System Administrator")
        sec.auth.create_account("sec", "SecPass!12", "Security Administrator")
        sec.auth.create_account("ana", "AnaPass!12", "Security Analyst")
        sec.auth.create_account("aud", "AudPass!12", "Read-Only Auditor")
        sec.auth.create_account("mnt", "MntPass!12", "Maintenance Operator")

        tokens = {u: sec.auth.authenticate(u, pw)[1] for u, pw in [
            ("sys", "SysPass!12"), ("sec", "SecPass!12"), ("ana", "AnaPass!12"),
            ("aud", "AudPass!12"), ("mnt", "MntPass!12"),
        ]}
        matrix = [
            ("approve_baselines", {"sys", "sec"}),
            ("approve_devices", {"sys", "sec"}),
            ("sign_policies", {"sys", "sec"}),
            ("manage_backups", {"sys", "sec"}),
            ("manage_certificates", {"sys", "sec"}),
            ("manage_endpoints", {"sys", "sec"}),
            ("manage_updates", {"sys", "sec"}),
            ("manage_assets", {"sys", "sec"}),
            ("manage_maintenance", {"sys", "sec", "mnt"}),
            ("export_reports", {"sys", "sec", "ana"}),
            ("manage_investigations", {"sys", "sec", "ana"}),
            ("view_audit", {"sys", "sec", "aud"}),
            ("view_sensitive_ids", {"sys", "sec", "ana"}),
            ("dual_approve", {"sys", "sec"}),
            ("request_change", {"sys", "mnt"}),
        ]
        for perm, allowed_users in matrix:
            for user, tok in tokens.items():
                if user in allowed_users:
                    assert sec.authorize(perm, token=tok) == user
                else:
                    with pytest.raises(PermissionError):
                        sec.authorize(perm, token=tok)
    finally:
        db.close()


# ---- Disaster Recovery Drill ----
def test_disaster_recovery_drill_full_evidence_and_recovery_exhaustion(tmp_path: Path):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"r" * 32)
    try:
        sec = SecurityRuntime(cfg, db, endpoint_id="DR-HOST", install_root=tmp_path)
        info = sec.auth.create_account("dradmin", "InitPass!12", "System Administrator", enable_totp=True)
        # Exhaust all 3 recovery codes -> 4th attempt MUST fail
        for i, rc in enumerate(info["recovery_codes"]):
            assert sec.auth.recover_account("dradmin", str(rc), f"NewPass!{i}234") is True
        assert sec.auth.recover_account("dradmin", str(info["recovery_codes"][0]), "Again!999") is False

        # Create realistic evidence + checkpoint + encrypted backup
        db.append_event(event_uuid="dr-ev-1", event_type="DEVICE_CONNECTED", endpoint_id="DR-HOST", summary="USB plugged")
        sec.checkpoints.record_checkpoint(sec.checkpoint_private_pem, storage_mode="local", policy_version=1)
        assert recovery_readiness_status(db)["ready"] is False

        enc_p, _sha = create_encrypted_backup(cfg.db_path, cfg.backups_path, "DisasterKey!9", audit_db=db, created_by="dradmin")
        ver = verify_encrypted_backup(enc_p, "DisasterKey!9", hmac_key=b"r" * 32, audit_db=db)
        assert ver["ok"] is True and ver["events"] == 1 and ver["event_chain_ok"] is True
        assert recovery_readiness_status(db)["ready"] is True

        # Restore to isolated replacement DB (simulating OS reinstall)
        reinstalled = tmp_path / "reinstalled.db"
        restore_encrypted_backup(enc_p, reinstalled, "DisasterKey!9")
        db2 = Database(reinstalled, hmac_key=b"r" * 32)
        try:
            assert db2.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_uuid='dr-ev-1'") == 1
            assert db2.fetch_scalar("SELECT COUNT(*) FROM evidence_checkpoints") == 1
            assert db2.verify_event_chain()[0] is True
        finally:
            db2.close()
    finally:
        db.close()


# ---- GUI Callbacks Coverage: Command Center (12 tabs), Enterprise Panel (4 tabs), Login & Wizard ----
def test_gui_command_center_enterprise_and_wizard_callbacks(qtbot, tmp_path: Path, monkeypatch):
    cfg = _mk_cfg(tmp_path)
    db = Database(cfg.db_path, hmac_key=b"g" * 32)
    audit = AuditLogger(db, hmac_key=b"g" * 32)
    sec = SecurityRuntime(cfg, db, audit, endpoint_id="S10-HOST", install_root=tmp_path)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCollector("S10-HOST"))
    win = MainWindow(cfg, db, agent, audit, auto_scan=False, security_runtime=sec)
    qtbot.addWidget(win)
    try:
        # Silence modal popups cleanly
        monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: QMessageBox.Ok))
        monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: QMessageBox.Ok))
        monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.Yes))

        # 1. First-Run Security Setup Wizard completion
        wiz = FirstRunSecurityWizard(sec, parent=win)
        qtbot.addWidget(wiz)
        wiz.ed_admin_user.setText("wizadmin")
        wiz.ed_admin_pw.setText("WizardPass!9")
        wiz.chk_mfa.setChecked(True)
        wiz.chk_dual.setChecked(True)
        wiz.accept()
        assert sec.setup_completed() is True
        assert sec.dual_control_enabled() is True
        assert wiz.created_account_info is not None

        # 2. AdminLoginDialog with TOTP
        dlg = AdminLoginDialog(sec, parent=win)
        qtbot.addWidget(dlg)
        dlg.ed_user.setText("wizadmin")
        dlg.ed_pass.setText("Wrong!")
        dlg._do_login()
        assert "failed" in dlg.lbl_status.text().lower()
        dlg.ed_pass.setText("WizardPass!9")
        dlg.ed_totp.setText(compute_totp(str(wiz.created_account_info["totp_secret"])))
        dlg._do_login()
        assert sec.session_token is not None

        # 3. Security Command Center live callbacks
        cc = win.security_center
        cc._verify_manifest()
        cc.tbl_keys.selectRow(0)
        cc._init_key()
        cc._rotate_key()
        cc.refresh_all()

        # Submit & reject self-approval on dual control
        monkeypatch.setattr(QInputDialog, "getItem", staticmethod(lambda *a, **k: ("policy_change", True)))
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("Test justification", True)))
        cc._submit_dc()
        cc.tbl_dc.selectRow(0)
        cc._decide_dc(True)  # self-approval blocked cleanly

        # Policy import (valid signed JSON)
        priv, pub = generate_ed25519_keypair()
        pol_file = tmp_path / "pol.json"
        pub_file = tmp_path / "pub.pem"
        pol_file.write_text(json.dumps(sign_policy_package("Centorion", {"t": 15}, "wizadmin", priv, version=1)), encoding="utf-8")
        pub_file.write_bytes(pub)
        paths_iter = iter([(str(pol_file), "JSON"), (str(pub_file), "PEM")])
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: next(paths_iter)))
        cc._import_signed_policy()
        assert sec.policy_store.active_version() == 1

        # Checkpoint create & verify
        cc._create_cp(external=False)
        cc._verify_cp()

        # Plain & encrypted backups + verify
        cc._create_plain_backup()
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("StrongBak!99", True)))
        cc._create_enc_backup()
        enc_path = db.fetch_one("SELECT backup_path FROM backup_history WHERE encrypted = 1")["backup_path"]
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (enc_path, "ENC")))
        cc._verify_enc_backup()
        assert recovery_readiness_status(db)["ready"] is True

        # Issue & revoke cert
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("EP-UI-1", True)))
        cc._issue_cert()
        cc.tbl_certs.selectRow(0)
        cc._revoke_cert()

        # Update verification (valid package)
        upd_zip = tmp_path / "upd.zip"
        manifest = {"publisher": "Centorion", "category": "security_policy_update", "version": "1.5.0", "files": {"r.json": compute_sha256(b"{}")}}
        with zipfile.ZipFile(upd_zip, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("manifest.sig", sign_payload(priv, canonical_json(manifest)))
            zf.writestr("r.json", b"{}")
        upd_iter = iter([(str(upd_zip), "ZIP"), (str(pub_file), "PEM")])
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: next(upd_iter)))
        cc._verify_update()
        assert "valid" in cc.txt_upd.toPlainText().lower()

        # Security History filter + incident escalation
        cc.ed_hist_filter.setText("wizadmin")
        cc._refresh_history()
        if cc.tbl_hist.rowCount() > 0:
            cc.tbl_hist.selectRow(0)
            cc._incident_from_audit()
            assert db.fetch_scalar("SELECT COUNT(*) FROM investigation_cases") >= 1

        # 4. Enterprise Panel live callbacks
        ep = win.enterprise_panel
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("AST-10", True)))
        ep._register_asset()
        ep.tbl_assets.selectRow(0)
        ep._transfer_owner()
        ep._show_qr()
        out_csv = tmp_path / "ep_assets.csv"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out_csv), "CSV")))
        ep._export_csv()
        assert out_csv.exists()
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("RAM:DIMM0", True)))
        ep._new_change()
        ep._run_sched()
        ep.refresh_all()
        assert ep.tbl_assets.rowCount() == 1
        assert ep.tbl_chg.rowCount() == 1

        # 5. Logout & lock check
        cc._logout_session()
        assert sec.session_token is None
    finally:
        win.close()
        agent.stop()
        db.close()
