"""12-tab Security Command Center hosted inside Module 20 (System Health) — zero extra sidebar items."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.backup import backup_database
from cybershield.management.enrollment import EnrollmentManager
from cybershield.security.admin_auth import EXTENDED_ROLES
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.encrypted_backup import (
    create_encrypted_backup,
    list_backup_history,
    record_backup_history,
    recovery_readiness_status,
    restore_encrypted_backup,
    verify_encrypted_backup,
)
from cybershield.security.input_guards import parse_safe_json
from cybershield.security.key_manager import KEY_PURPOSES
from cybershield.security.offline_updater import verify_offline_update_package
from cybershield.security.runtime import SecurityRuntime, detect_db_confidentiality


def _status_color(val: str) -> str:
    up = (val or "").upper()
    if up in ("VERIFIED", "PROTECTED", "ACTIVE", "RECOVERY_READY", "OK", "APPROVED", "EXECUTED"):
        return "#22C55E"
    if up in ("PARTIALLY_PROTECTED", "DEVELOPMENT_MANIFEST_VERIFIED", "PENDING"):
        return "#F59E0B"
    if up in ("VERIFICATION_FAILED", "FAILED", "MISSING_KEY_FILE", "REJECTED", "EXPIRED"):
        return "#EF4444"
    return "#94A3B8"


def _mk_table(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(QTableWidget.SelectRows)
    t.setSelectionMode(QTableWidget.SingleSelection)
    t.setEditTriggers(QTableWidget.NoEditTriggers)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
    return t


def _fill(t: QTableWidget, rows: list[list[object]], color_col: Optional[int] = None, row_ids: Optional[list[str]] = None) -> None:
    t.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            text = "Unavailable" if val is None or val == "" else str(val)
            it = QTableWidgetItem(text)
            if c == 0 and row_ids and r < len(row_ids):
                it.setData(Qt.UserRole, row_ids[r])
            if color_col is not None and c == color_col:
                it.setForeground(QColor(_status_color(text)))
            t.setItem(r, c, it)


class SecurityCommandCenterWidget(QWidget):
    """All 12 Sprint 9 Security Protection tabs backed by real SecurityRuntime state."""

    def __init__(self, sec_runtime: SecurityRuntime, certs: CertificateManager, enrollment: EnrollmentManager, on_auth_change=None, parent=None) -> None:
        super().__init__(parent)
        self.sec = sec_runtime
        self.certs = certs
        self.enrollment = enrollment
        self.on_auth_change = on_auth_change

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 6, 0, 0)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        self.tabs.addTab(self._build_overview_tab(), "1. Security Overview")
        self.tabs.addTab(self._build_app_integrity_tab(), "2. Application Integrity")
        self.tabs.addTab(self._build_keys_tab(), "3. Key Protection")
        self.tabs.addTab(self._build_auth_tab(), "4. Authentication")
        self.tabs.addTab(self._build_dual_tab(), "5. Admin Approval")
        self.tabs.addTab(self._build_policy_tab(), "6. Policy Authenticity")
        self.tabs.addTab(self._build_evidence_tab(), "7. Evidence Integrity")
        self.tabs.addTab(self._build_db_tab(), "8. Database Protection")
        self.tabs.addTab(self._build_backup_tab(), "9. Backup & Recovery")
        self.tabs.addTab(self._build_certs_tab(), "10. Certificates")
        self.tabs.addTab(self._build_updates_tab(), "11. Update Verification")
        self.tabs.addTab(self._build_history_tab(), "12. Security History")

    def _guard(self, permission: str) -> Optional[str]:
        try:
            return self.sec.authorize(permission)
        except PermissionError as exc:
            QMessageBox.warning(self, "Authorization Required", str(exc))
            return None

    # ---- Tab 1: Security Overview ----
    def _build_overview_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_ref = QPushButton("Refresh Diagnostics")
        b_ref.setObjectName("PrimaryBtn")
        b_ref.clicked.connect(self.refresh_all)
        bar.addWidget(b_ref)
        self.lbl_ov_summary = QLabel("Live runtime security diagnostics (never marks unconfigured controls verified).")
        bar.addWidget(self.lbl_ov_summary, 1)
        lay.addLayout(bar)
        self.tbl_ov = _mk_table(["Control", "Status", "Current Protection", "Required Protection", "Evidence Source", "Last Check", "Last Failure", "Suggested Action"])
        lay.addWidget(self.tbl_ov, 1)
        return w

    # ---- Tab 2: Application Integrity ----
    def _build_app_integrity_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b = QPushButton("Verify Application Manifest Now")
        b.setObjectName("PrimaryBtn")
        b.clicked.connect(self._verify_manifest)
        bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        self.txt_manifest = QTextEdit()
        self.txt_manifest.setReadOnly(True)
        lay.addWidget(self.txt_manifest, 1)
        return w

    def _verify_manifest(self) -> None:
        res = self.sec.verify_manifest()
        self.txt_manifest.setPlainText(json.dumps(res, indent=2))
        self.refresh_all()

    # ---- Tab 3: Key Protection ----
    def _build_keys_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_init = QPushButton("Initialize Selected Purpose")
        b_init.clicked.connect(self._init_key)
        b_rot = QPushButton("Rotate Selected Key (Archive Old)")
        b_rot.setObjectName("PrimaryBtn")
        b_rot.clicked.connect(self._rotate_key)
        bar.addWidget(b_init)
        bar.addWidget(b_rot)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_keys = _mk_table(["Purpose", "Status", "Protection Level", "Version", "OS Owner Identity", "Archived Versions", "Last Rotated"])
        lay.addWidget(self.tbl_keys, 1)
        return w

    def _selected_key_purpose(self) -> Optional[str]:
        row = self.tbl_keys.currentRow()
        if row < 0:
            return None
        it = self.tbl_keys.item(row, 0)
        return it.text() if it and it.text() in KEY_PURPOSES else None

    def _init_key(self) -> None:
        if not self._guard("manage_certificates"):
            return
        purpose = self._selected_key_purpose()
        if not purpose:
            return
        try:
            _k, lvl = self.sec.key_manager.get_or_create_key(purpose)
            QMessageBox.information(self, "Key Initialized", f"Purpose '{purpose}' initialized at {lvl}.")
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Key Error", str(exc))

    def _rotate_key(self) -> None:
        actor = self._guard("manage_certificates")
        if not actor:
            return
        purpose = self._selected_key_purpose()
        if not purpose:
            return
        try:
            res = self.sec.key_manager.rotate_key(purpose)
            self.sec.audit.record(actor, "key_rotated", "key_manager", purpose, res)
            QMessageBox.information(self, "Key Rotated", f"'{purpose}' rotated to v{res['version']} (archived={res['archived_count']}).")
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Rotation Failed", str(exc))

    # ---- Tab 4: Authentication ----
    def _build_auth_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.lbl_auth_state = QLabel("")
        lay.addWidget(self.lbl_auth_state)
        bar = QHBoxLayout()
        b_create = QPushButton("Create Account")
        b_create.setObjectName("PrimaryBtn")
        b_create.clicked.connect(self._create_account)
        b_mfa = QPushButton("Enroll / Replace MFA (Selected)")
        b_mfa.clicked.connect(self._enroll_mfa)
        b_logout = QPushButton("Logout / Lock Session")
        b_logout.clicked.connect(self._logout_session)
        bar.addWidget(b_create)
        bar.addWidget(b_mfa)
        bar.addWidget(b_logout)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_accounts = _mk_table(["Username", "Role", "MFA Enrolled", "Recovery Codes Left", "Failed Attempts", "Locked"])
        lay.addWidget(self.tbl_accounts, 1)
        return w

    def _create_account(self) -> None:
        actor = self._guard("manage_endpoints") if self.sec.auth.has_any_account() else "bootstrap"
        if not actor:
            return
        user, ok = QInputDialog.getText(self, "Create Account", "Username:")
        if not ok or not user.strip():
            return
        pw, ok = QInputDialog.getText(self, "Create Account", "Password (min 8 chars):", QLineEdit.Password)
        if not ok or len(pw) < 8:
            QMessageBox.warning(self, "Weak Password", "Password must be at least 8 characters.")
            return
        role, ok = QInputDialog.getItem(self, "Select Role", "Role:", list(EXTENDED_ROLES.keys()), 0, False)
        if not ok:
            return
        use_mfa = QMessageBox.question(self, "Offline MFA", "Enroll RFC 6238 TOTP MFA now?") == QMessageBox.Yes
        try:
            info = self.sec.auth.create_account(user.strip(), pw, role, enable_totp=use_mfa, actor=actor)
            msg = f"Account '{info['username']}' ({info['role']}) created.\nOne-time recovery codes (store offline):\n" + "\n".join(info["recovery_codes"])
            if info["totp_secret"]:
                msg += f"\n\nTOTP Seed (shown once — enter in offline authenticator):\n{info['totp_secret']}"
            QMessageBox.information(self, "Account Created", msg)
            self.refresh_all()
            if self.on_auth_change:
                self.on_auth_change()
        except Exception as exc:
            QMessageBox.warning(self, "Error", str(exc))

    def _enroll_mfa(self) -> None:
        actor = self._guard("manage_endpoints")
        if not actor:
            return
        row = self.tbl_accounts.currentRow()
        if row < 0:
            return
        user = self.tbl_accounts.item(row, 0).text()
        info = self.sec.auth.enroll_or_replace_mfa(user, actor=actor)
        QMessageBox.information(
            self,
            "MFA Enrolled",
            f"New TOTP Seed for '{user}' (shown once):\n{info['totp_secret']}\n\nNew recovery codes:\n" + "\n".join(info["recovery_codes"]),
        )
        self.refresh_all()

    def _logout_session(self) -> None:
        self.sec.auth.logout(self.sec.session_token)
        self.sec.session_token = None
        if self.on_auth_change:
            self.on_auth_change()
        self.refresh_all()

    # ---- Tab 5: Dual Approval ----
    def _build_dual_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_sub = QPushButton("Submit Request")
        b_sub.clicked.connect(self._submit_dc)
        b_app = QPushButton("Approve Selected")
        b_app.setObjectName("SuccessBtn")
        b_app.clicked.connect(lambda: self._decide_dc(True))
        b_rej = QPushButton("Reject Selected")
        b_rej.setObjectName("DangerBtn")
        b_rej.clicked.connect(lambda: self._decide_dc(False))
        bar.addWidget(b_sub)
        bar.addWidget(b_app)
        bar.addWidget(b_rej)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_dc = _mk_table(["Request ID", "Operation", "Requester", "Approver", "Status", "Justification", "Expires At"])
        lay.addWidget(self.tbl_dc, 1)
        return w

    def _submit_dc(self) -> None:
        actor = self._guard("request_change") if self.sec.auth.has_any_account() else self.sec.cfg.current_admin
        if not actor:
            return
        op, ok = QInputDialog.getItem(self, "Dual-Control Request", "Operation:", [
            "policy_change", "baseline_replace", "privilege_elevation", "monitoring_exception",
            "sensitive_export", "backup_restore", "ca_replacement", "update_approval",
        ], 0, False)
        if not ok:
            return
        just, ok = QInputDialog.getText(self, "Justification", "Administrative justification:")
        if not ok or not just.strip():
            return
        rid = self.sec.dual_control.submit(op, {"requested_at": utc_now_iso()}, actor, just.strip())
        QMessageBox.information(self, "Submitted", f"Request {rid[:8]} pending independent approval.")
        self.refresh_all()

    def _decide_dc(self, approve: bool) -> None:
        actor = self._guard("dual_approve")
        if not actor:
            return
        row = self.tbl_dc.currentRow()
        if row < 0:
            return
        rid = self.tbl_dc.item(row, 0).data(Qt.UserRole)
        try:
            self.sec.dual_control.decide(str(rid), actor, approve=approve)
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Dual-Control Decision Blocked", str(exc))

    # ---- Tab 6: Policy Authenticity ----
    def _build_policy_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_imp = QPushButton("Import Signed Policy JSON")
        b_imp.setObjectName("PrimaryBtn")
        b_imp.clicked.connect(self._import_signed_policy)
        b_prof = QPushButton("Assign Org Policy Profile")
        b_prof.clicked.connect(self._assign_profile)
        bar.addWidget(b_imp)
        bar.addWidget(b_prof)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_pol_hist = _mk_table(["Version", "Organization", "Scope", "Approved By", "Status", "Reason", "Created At"])
        lay.addWidget(self.tbl_pol_hist, 1)
        return w

    def _import_signed_policy(self) -> None:
        actor = self._guard("sign_policies")
        if not actor:
            return
        pkg_path, _ = QFileDialog.getOpenFileName(self, "Select Signed Policy JSON", "", "JSON (*.json)")
        if not pkg_path:
            return
        pub_path, _ = QFileDialog.getOpenFileName(self, "Select Trusted Public Key (PEM)", "", "PEM (*.pem)")
        if not pub_path:
            return
        try:
            env = parse_safe_json(Path(pkg_path).read_text(encoding="utf-8"))
            ok, msg = self.sec.policy_store.import_and_activate(env, Path(pub_path).read_bytes(), actor=actor)
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Policy Import", msg)
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Policy Import Failed", str(exc))

    def _assign_profile(self) -> None:
        actor = self._guard("edit_policies")
        if not actor:
            return
        profs = self.sec.profiles.list_profiles()
        names = [p["profile_id"] for p in profs]
        pid, ok = QInputDialog.getItem(self, "Assign Policy Profile", "Organization Profile:", names, 0, False)
        if not ok:
            return
        self.sec.profiles.assign("organization", "default", pid)
        self.sec.audit.record(actor, "policy_profile_assigned", "policy_profile", pid)
        QMessageBox.information(self, "Profile Assigned", f"Organization profile set to '{pid}'.")

    # ---- Tab 7: Evidence Integrity ----
    def _build_evidence_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_cp = QPushButton("Create Local Checkpoint")
        b_cp.setObjectName("PrimaryBtn")
        b_cp.clicked.connect(lambda: self._create_cp(external=False))
        b_ext = QPushButton("Export External Checkpoint")
        b_ext.clicked.connect(lambda: self._create_cp(external=True))
        b_ver = QPushButton("Verify Latest Checkpoint")
        b_ver.clicked.connect(self._verify_cp)
        bar.addWidget(b_cp)
        bar.addWidget(b_ext)
        bar.addWidget(b_ver)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_cp = _mk_table(["Seq", "Mode", "Events", "Enrichments", "Policy v", "Baseline v", "Status", "Location", "Created At"])
        lay.addWidget(self.tbl_cp, 1)
        return w

    def _create_cp(self, *, external: bool) -> None:
        actor = self._guard("manage_backups")
        if not actor:
            return
        out_path: Optional[Path] = None
        mode = "local"
        if external:
            p, _ = QFileDialog.getSaveFileName(self, "Export Independent Checkpoint", "checkpoint.json", "JSON (*.json)")
            if not p:
                return
            out_path = Path(p)
            mode = "external_media"
        env = self.sec.checkpoints.record_checkpoint(
            self.sec.checkpoint_private_pem,
            storage_mode=mode,
            output_path=out_path,
            policy_version=self.sec.policy_store.active_version(),
            actor=actor,
        )
        QMessageBox.information(self, "Checkpoint Created", f"Seq #{env['checkpoint']['checkpoint_seq']} ({mode}) recorded.")
        self.refresh_all()

    def _verify_cp(self) -> None:
        res = self.sec.checkpoints.verify_latest(self.sec.checkpoint_public_pem)
        QMessageBox.information(self, "Checkpoint Verification", json.dumps(res, indent=2))
        self.refresh_all()

    # ---- Tab 8: Database Protection ----
    def _build_db_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.txt_db_prot = QTextEdit()
        self.txt_db_prot.setReadOnly(True)
        lay.addWidget(self.txt_db_prot, 1)
        return w

    # ---- Tab 9: Backup & Recovery ----
    def _build_backup_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.lbl_recovery = QLabel("")
        lay.addWidget(self.lbl_recovery)
        bar = QHBoxLayout()
        b_enc = QPushButton("Create Encrypted Backup (AES-256-GCM)")
        b_enc.setObjectName("PrimaryBtn")
        b_enc.clicked.connect(self._create_enc_backup)
        b_plain = QPushButton("Create Plain Verified Backup")
        b_plain.clicked.connect(self._create_plain_backup)
        b_ver = QPushButton("Verify Encrypted Backup (Isolated Restore)")
        b_ver.setObjectName("SuccessBtn")
        b_ver.clicked.connect(self._verify_enc_backup)
        b_res = QPushButton("Restore Encrypted Backup to Folder")
        b_res.clicked.connect(self._restore_enc_backup)
        bar.addWidget(b_enc)
        bar.addWidget(b_plain)
        bar.addWidget(b_ver)
        bar.addWidget(b_res)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_bak = _mk_table(["Created At", "Encrypted", "Verification", "Size (B)", "Created By", "Verified Restore At", "Path"])
        lay.addWidget(self.tbl_bak, 1)
        return w

    def _create_enc_backup(self) -> None:
        actor = self._guard("manage_backups")
        if not actor:
            return
        pw, ok = QInputDialog.getText(self, "Backup Passphrase", "Enter passphrase (min 8 chars — never logged):", QLineEdit.Password)
        if not ok or len(pw) < 8:
            QMessageBox.warning(self, "Invalid Passphrase", "Passphrase must be at least 8 characters.")
            return
        try:
            path, sha = create_encrypted_backup(self.sec.cfg.db_path, self.sec.cfg.backups_path, pw, audit_db=self.sec.db, created_by=actor)
            self.sec.audit.record(actor, "encrypted_backup_created", "database", str(path), {"sha256": sha})
            QMessageBox.information(self, "Encrypted Backup Created", f"Saved:\n{path}\nSHA-256: {sha[:24]}...")
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Backup Failed", str(exc))

    def _create_plain_backup(self) -> None:
        actor = self._guard("manage_backups")
        if not actor:
            return
        path, sha = backup_database(self.sec.cfg.db_path, self.sec.cfg.backups_path)
        record_backup_history(self.sec.db, path, encrypted=False, sha256=sha, created_by=actor)
        self.sec.audit.record(actor, "backup_created", "database", str(path), {"sha256": sha})
        self.refresh_all()

    def _verify_enc_backup(self) -> None:
        actor = self._guard("manage_backups")
        if not actor:
            return
        p, _ = QFileDialog.getOpenFileName(self, "Select Encrypted Backup", str(self.sec.cfg.backups_path), "Encrypted DB (*.enc)")
        if not p:
            return
        pw, ok = QInputDialog.getText(self, "Verify Backup", "Backup passphrase:", QLineEdit.Password)
        if not ok:
            return
        try:
            res = verify_encrypted_backup(Path(p), pw, hmac_key=getattr(self.sec.db, "_hmac_key", None), audit_db=self.sec.db)
            self.sec.audit.record(actor, "backup_restore_verified", "database", p, {"ok": res["ok"]})
            QMessageBox.information(self, "Isolated Restore Verification", json.dumps(res, indent=2))
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Verification Failed", str(exc))

    def _restore_enc_backup(self) -> None:
        actor = self._guard("manage_backups")
        if not actor:
            return
        p, _ = QFileDialog.getOpenFileName(self, "Select Encrypted Backup", str(self.sec.cfg.backups_path), "Encrypted DB (*.enc)")
        if not p:
            return
        d = QFileDialog.getExistingDirectory(self, "Select Isolated Restore Directory")
        if not d:
            return
        pw, ok = QInputDialog.getText(self, "Restore Backup", "Backup passphrase:", QLineEdit.Password)
        if not ok:
            return
        try:
            target = Path(d) / "cybershield_restored.db"
            restore_encrypted_backup(Path(p), target, pw)
            self.sec.audit.record(actor, "backup_restored", "database", str(target))
            QMessageBox.information(self, "Restored", f"Decrypted and verified database saved to:\n{target}")
        except Exception as exc:
            QMessageBox.warning(self, "Restore Failed", str(exc))

    # ---- Tab 10: Certificate Management ----
    def _build_certs_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_iss = QPushButton("Issue / Renew Endpoint Certificate")
        b_iss.setObjectName("PrimaryBtn")
        b_iss.clicked.connect(self._issue_cert)
        b_rev = QPushButton("Revoke Selected")
        b_rev.setObjectName("DangerBtn")
        b_rev.clicked.connect(self._revoke_cert)
        bar.addWidget(b_iss)
        bar.addWidget(b_rev)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_certs = _mk_table(["Endpoint ID", "Hostname", "Cert Serial", "Status", "Enrolled At", "Last Heartbeat"])
        lay.addWidget(self.tbl_certs, 1)
        return w

    def _issue_cert(self) -> None:
        actor = self._guard("manage_certificates")
        if not actor:
            return
        ep, ok = QInputDialog.getText(self, "Issue Certificate", "Endpoint ID:")
        if not ok or not ep.strip():
            return
        res = self.enrollment.enroll_agent(ep.strip(), ep.strip())
        self.sec.audit.record(actor, "certificate_issued", "certificate", ep.strip(), {"serial": res["cert_serial"]})
        QMessageBox.information(self, "Certificate Issued", f"Serial: {res['cert_serial']}\nCert: {res['cert_path']}")
        self.refresh_all()

    def _revoke_cert(self) -> None:
        actor = self._guard("manage_certificates")
        if not actor:
            return
        row = self.tbl_certs.currentRow()
        if row < 0:
            return
        ep = self.tbl_certs.item(row, 0).text()
        self.enrollment.revoke_agent(ep)
        self.sec.audit.record(actor, "certificate_revoked", "certificate", ep)
        self.refresh_all()

    # ---- Tab 11: Update Verification ----
    def _build_updates_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b = QPushButton("Verify Offline Signed Update (.zip)")
        b.setObjectName("PrimaryBtn")
        b.clicked.connect(self._verify_update)
        bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        self.txt_upd = QTextEdit()
        self.txt_upd.setReadOnly(True)
        lay.addWidget(self.txt_upd, 1)
        return w

    def _verify_update(self) -> None:
        if not self._guard("manage_updates"):
            return
        zp, _ = QFileDialog.getOpenFileName(self, "Select Offline Update Package", "", "ZIP (*.zip)")
        if not zp:
            return
        pk, _ = QFileDialog.getOpenFileName(self, "Select Trusted Publisher Public Key", "", "PEM (*.pem)")
        if not pk:
            return
        try:
            res = verify_offline_update_package(Path(zp), Path(pk).read_bytes())
            self.txt_upd.setPlainText(json.dumps(res, indent=2))
        except Exception as exc:
            self.txt_upd.setPlainText(f"REJECTED: {exc}")

    # ---- Tab 12: Security History ----
    def _build_history_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.ed_hist_filter = QLineEdit()
        self.ed_hist_filter.setPlaceholderText("Filter by admin or operation...")
        self.ed_hist_filter.textChanged.connect(self._refresh_history)
        b_inc = QPushButton("Create Incident from Selected Audit Row")
        b_inc.clicked.connect(self._incident_from_audit)
        bar.addWidget(self.ed_hist_filter, 1)
        bar.addWidget(b_inc)
        lay.addLayout(bar)
        self.tbl_hist = _mk_table(["Timestamp", "Actor", "Action", "Target Type", "Target ID", "Details"])
        lay.addWidget(self.tbl_hist, 1)
        return w

    def _incident_from_audit(self) -> None:
        actor = self._guard("manage_investigations")
        if not actor:
            return
        row = self.tbl_hist.currentRow()
        if row < 0:
            return
        action = self.tbl_hist.item(row, 2).text()
        target = self.tbl_hist.item(row, 4).text()
        self.sec.db.execute(
            "INSERT INTO investigation_cases (case_uuid, title, asset_name, severity, status, assigned_to, summary, created_at, updated_at) VALUES (?, ?, ?, 'Medium', 'Open', ?, ?, ?, ?)",
            (str(uuid.uuid4()), f"Audit Review: {action}", target, actor, f"Escalated from audit log ({action})", utc_now_iso(), utc_now_iso()),
        )
        QMessageBox.information(self, "Incident Created", f"Investigation opened for '{action}'.")

    def _refresh_history(self) -> None:
        q = (self.ed_hist_filter.text() or "").strip().lower()
        rows = self.sec.db.fetch_all("SELECT timestamp, actor, action, target_type, target_id, details_json FROM administrative_audit ORDER BY id DESC LIMIT 200")
        filtered = [
            [r["timestamp"], r["actor"], r["action"], r["target_type"], r["target_id"], r["details_json"]]
            for r in rows
            if not q or q in str(r["actor"]).lower() or q in str(r["action"]).lower()
        ]
        _fill(self.tbl_hist, filtered)

    def refresh_all(self) -> None:
        cert_status = "ACTIVE" if self.enrollment.list_agents() else "NOT_CONFIGURED"
        diags = self.sec.diagnostics(cert_status=cert_status)
        _fill(
            self.tbl_ov,
            [[d["control"], d["status"], d["current_protection"], d["required_protection"], d["evidence_source"], d["last_check"], d["last_failure"], d["suggested_action"]] for d in diags],
            color_col=1,
        )
        verified_n = sum(1 for d in diags if d["status"] in ("VERIFIED", "PROTECTED"))
        self.lbl_ov_summary.setText(f"{verified_n} / {len(diags)} controls verified/protected (honest status; unconfigured controls excluded from active claims).")

        self.txt_manifest.setPlainText(json.dumps(self.sec.last_manifest_result, indent=2))
        keys = self.sec.key_manager.inspect_all_keys()
        _fill(self.tbl_keys, [[k["purpose"], k["status"], k["level"], k["version"], k["owner_identity"], k["archived_versions"], k["rotated_at"] or "Never"] for k in keys], color_col=1)

        self.lbl_auth_state.setText(f"Active identity: {self.sec.current_actor()}")
        accs = self.sec.auth.list_accounts()
        _fill(self.tbl_accounts, [[a["username"], a["role"], "Yes" if a["mfa_enabled"] else "No", a["recovery_codes_remaining"], a["failed_attempts"], "Yes" if a["locked"] else "No"] for a in accs])

        dcs = self.sec.dual_control.list_requests()
        _fill(self.tbl_dc, [[d["request_uuid"][:8], d["operation"], d["requester"], d["approver"] or "Pending", d["status"], d["justification"], d["expires_at"]] for d in dcs], color_col=4, row_ids=[d["request_uuid"] for d in dcs])

        pols = self.sec.policy_store.history()
        _fill(self.tbl_pol_hist, [[p["version"], p["organization"], p["scope"], p["approved_by"], p["status"], p["reason"], p["created_at"]] for p in pols], color_col=4)

        cps = self.sec.checkpoints.list_checkpoints()
        _fill(self.tbl_cp, [[c["checkpoint_seq"], c["storage_mode"], c["event_count"], c["enrichment_count"], c["policy_version"], c["baseline_version"], c["verified_status"], c["location"], c["created_at"]] for c in cps], color_col=6)

        dbc = detect_db_confidentiality()
        self.txt_db_prot.setPlainText(json.dumps(dbc, indent=2))

        rec = recovery_readiness_status(self.sec.db)
        self.lbl_recovery.setText(f"Recovery Readiness: {rec['status']} — {rec['detail']}")
        baks = list_backup_history(self.sec.db)
        _fill(self.tbl_bak, [[b["created_at"], "AES-256-GCM" if b["encrypted"] else "Plain", b["verification_status"], b["size_bytes"], b["created_by"], b["verified_restore_at"] or "Not verified", b["backup_path"]] for b in baks], color_col=2)

        ags = self.enrollment.list_agents()
        _fill(self.tbl_certs, [[a["endpoint_id"], a["hostname"], a["cert_serial"], a["status"], a["enrolled_at"], a["last_heartbeat"]] for a in ags], color_col=3)
        self._refresh_history()
