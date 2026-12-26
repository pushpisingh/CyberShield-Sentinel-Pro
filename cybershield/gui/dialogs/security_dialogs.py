"""Sprint 9 dialogs: Administrator Login (with offline TOTP + recovery) and 12-Step First-Run Security Setup Wizard."""

from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from cybershield.core.config import save_config
from cybershield.security.admin_auth import EXTENDED_ROLES
from cybershield.security.runtime import SecurityRuntime


class AdminLoginDialog(QDialog):
    """Offline RBAC login supporting RFC 6238 TOTP and one-time recovery code reset."""

    def __init__(self, sec_runtime: SecurityRuntime, parent=None) -> None:
        super().__init__(parent)
        self.sec = sec_runtime
        self.authenticated_token: Optional[str] = None
        self.authenticated_user: Optional[str] = None
        self.setWindowTitle("CyberShield Sentinel Pro — Administrator Login")
        self.resize(420, 290)

        lay = QVBoxLayout(self)
        lay.addWidget(QLabel("Authenticate with your local CyberShield administrator account (offline)."))
        form = QFormLayout()
        self.ed_user = QLineEdit()
        self.ed_pass = QLineEdit()
        self.ed_pass.setEchoMode(QLineEdit.Password)
        self.ed_totp = QLineEdit()
        self.ed_totp.setPlaceholderText("6-digit code (if MFA enrolled)")
        form.addRow("Username:", self.ed_user)
        form.addRow("Password:", self.ed_pass)
        form.addRow("TOTP Code:", self.ed_totp)
        lay.addLayout(form)

        self.lbl_status = QLabel("")
        self.lbl_status.setStyleSheet("color: #EF4444;")
        lay.addWidget(self.lbl_status)

        btns = QHBoxLayout()
        b_login = QPushButton("Sign In")
        b_login.setObjectName("PrimaryBtn")
        b_login.clicked.connect(self._do_login)
        b_rec = QPushButton("Recover with Code")
        b_rec.clicked.connect(self._do_recover)
        b_cancel = QPushButton("Cancel")
        b_cancel.clicked.connect(self.reject)
        btns.addWidget(b_login)
        btns.addWidget(b_rec)
        btns.addStretch()
        btns.addWidget(b_cancel)
        lay.addLayout(btns)

    def _do_login(self) -> None:
        ok, tok, reason = self.sec.auth.authenticate(
            self.ed_user.text().strip(),
            self.ed_pass.text(),
            totp_code=self.ed_totp.text().strip() or None,
        )
        if ok and tok:
            self.authenticated_token = tok
            self.authenticated_user = self.ed_user.text().strip()
            self.sec.session_token = tok
            self.accept()
            return
        self.lbl_status.setText(f"Authentication failed: {reason}")

    def _do_recover(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("One-Time Recovery Code Reset")
        fl = QFormLayout(dlg)
        u = QLineEdit(self.ed_user.text().strip())
        code = QLineEdit()
        npw = QLineEdit()
        npw.setEchoMode(QLineEdit.Password)
        fl.addRow("Username:", u)
        fl.addRow("Recovery Code:", code)
        fl.addRow("New Password (min 8):", npw)
        b_ok = QPushButton("Reset Password")
        b_ok.clicked.connect(dlg.accept)
        fl.addRow("", b_ok)
        if dlg.exec() == QDialog.Accepted:
            if len(npw.text()) < 8:
                QMessageBox.warning(self, "Weak Password", "New password must be at least 8 characters.")
                return
            if self.sec.auth.recover_account(u.text().strip(), code.text().strip(), npw.text()):
                QMessageBox.information(self, "Recovered", "Password reset succeeded. That recovery code is now consumed.")
            else:
                QMessageBox.warning(self, "Failed", "Invalid username or recovery code.")


class FirstRunSecurityWizard(QWizard):
    """12-step offline first-run security setup wizard (never auto-trusts hardware or uses default passwords)."""

    def __init__(self, sec_runtime: SecurityRuntime, parent=None) -> None:
        super().__init__(parent)
        self.sec = sec_runtime
        self.setWindowTitle("CyberShield Sentinel Pro — First-Run Security Setup Wizard")
        self.resize(640, 460)
        self.created_account_info: Optional[dict] = None

        # Step 1: Deployment mode
        p1 = QWizardPage()
        p1.setTitle("1. Select Deployment Mode")
        l1 = QFormLayout(p1)
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItems(["standalone", "portable_audit", "managed_endpoint", "central_console"])
        l1.addRow("Deployment Mode:", self.cmb_mode)
        self.addPage(p1)

        # Step 2: Initial administrator
        p2 = QWizardPage()
        p2.setTitle("2. Create Initial Administrator")
        l2 = QFormLayout(p2)
        self.ed_admin_user = QLineEdit("secadmin")
        self.ed_admin_pw = QLineEdit()
        self.ed_admin_pw.setEchoMode(QLineEdit.Password)
        self.cmb_role = QComboBox()
        self.cmb_role.addItems(list(EXTENDED_ROLES.keys()))
        l2.addRow("Administrator Username:", self.ed_admin_user)
        l2.addRow("Password (min 8 chars):", self.ed_admin_pw)
        l2.addRow("Role:", self.cmb_role)
        l2.addRow(QLabel("No default or universal passwords are ever created."))
        self.addPage(p2)

        # Step 3: Organization settings
        p3 = QWizardPage()
        p3.setTitle("3. Organization Settings")
        l3 = QFormLayout(p3)
        self.ed_org = QLineEdit(self.sec.cfg.organization)
        self.ed_ep = QLineEdit(self.sec.cfg.endpoint_name)
        l3.addRow("Organization:", self.ed_org)
        l3.addRow("Endpoint Identifier:", self.ed_ep)
        self.addPage(p3)

        # Step 4: Authentication & MFA
        p4 = QWizardPage()
        p4.setTitle("4. Configure Authentication & Offline MFA")
        l4 = QVBoxLayout(p4)
        self.chk_mfa = QCheckBox("Enroll offline RFC 6238 TOTP MFA for initial administrator")
        self.chk_dual = QCheckBox("Enable optional dual-administrator approval for sensitive actions")
        l4.addWidget(self.chk_mfa)
        l4.addWidget(self.chk_dual)
        l4.addWidget(QLabel("One-time recovery codes will be shown once upon completion."))
        self.addPage(p4)

        # Step 5: Key storage review
        p5 = QWizardPage()
        p5.setTitle("5. Review Protected Key Storage")
        l5 = QVBoxLayout(p5)
        ks = self.sec.key_manager.status_summary()
        t5 = QTextEdit()
        t5.setReadOnly(True)
        t5.setPlainText(
            f"Active Protection Level: {ks['active_level']}\n"
            f"Windows DPAPI Available: {ks['dpapi_available']}\n"
            f"OS Key Owner Identity: {ks['owner_identity']}\n"
            f"Hardware TPM Level A: Requires elevated TPM 2.0 host.\n"
        )
        l5.addWidget(t5)
        self.addPage(p5)

        # Step 6: Backup location
        p6 = QWizardPage()
        p6.setTitle("6. Configure Backup Location")
        l6 = QFormLayout(p6)
        self.ed_backup_dir = QLineEdit(str(self.sec.cfg.backups_path))
        l6.addRow("Backup Directory:", self.ed_backup_dir)
        self.addPage(p6)

        # Step 7: Security policy profile
        p7 = QWizardPage()
        p7.setTitle("7. Select Security Policy Profile")
        l7 = QFormLayout(p7)
        self.cmb_profile = QComboBox()
        for prof in self.sec.profiles.list_profiles():
            self.cmb_profile.addItem(f"{prof['name']} ({prof['profile_id']})", prof["profile_id"])
        l7.addRow("Policy Profile:", self.cmb_profile)
        self.addPage(p7)

        # Step 8: Monitoring capabilities
        p8 = QWizardPage()
        p8.setTitle("8. Review Monitoring Capabilities")
        l8 = QVBoxLayout(p8)
        t8 = QTextEdit()
        t8.setReadOnly(True)
        t8.setPlainText(
            "Default Mode: Read-only, offline-first.\n"
            "- Hardware inventory & USB/Bluetooth monitoring active.\n"
            "- Router/switch config comparison requires authorized exports.\n"
            "- Secure Boot / TPM may require elevated permissions on Windows.\n"
            "- Passive hardware interposers without digital interfaces cannot be seen by software."
        )
        l8.addWidget(t8)
        self.addPage(p8)

        # Step 9: Optional management enrollment
        p9 = QWizardPage()
        p9.setTitle("9. Optional Central Management Enrollment")
        l9 = QVBoxLayout(p9)
        self.chk_console = QCheckBox("Enable central LAN management console enrollment later (disabled by default)")
        l9.addWidget(self.chk_console)
        self.addPage(p9)

        # Step 10: Initial hardware inventory summary
        p10 = QWizardPage()
        p10.setTitle("10. Initial Hardware Inventory")
        l10 = QVBoxLayout(p10)
        dev_n = self.sec.db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices")
        l10.addWidget(QLabel(f"Currently observed hardware devices in database: {dev_n}."))
        l10.addWidget(QLabel("Use 'Scan Now' on Dashboard after setup to refresh inventory."))
        self.addPage(p10)

        # Step 11: Baseline review reminder
        p11 = QWizardPage()
        p11.setTitle("11. Review Proposed Hardware Baseline")
        l11 = QVBoxLayout(p11)
        l11.addWidget(QLabel("IMPORTANT: Observed hardware is NEVER automatically trusted as a baseline."))
        l11.addWidget(QLabel("After setup, open module '10 Trusted Baselines' to explicitly review and approve."))
        self.addPage(p11)

        # Step 12: Confirm setup
        p12 = QWizardPage()
        p12.setTitle("12. Confirm Security Setup")
        l12 = QVBoxLayout(p12)
        l12.addWidget(QLabel("Click Finish to apply settings, create your administrator account (if password entered), and record setup completion."))
        self.addPage(p12)

    def accept(self) -> None:
        self.sec.cfg.deployment_mode = self.cmb_mode.currentText()
        self.sec.cfg.organization = self.ed_org.text().strip() or self.sec.cfg.organization
        self.sec.cfg.endpoint_name = self.ed_ep.text().strip() or self.sec.cfg.endpoint_name
        save_config(self.sec.cfg)

        pw = self.ed_admin_pw.text()
        if pw:
            if len(pw) < 8:
                QMessageBox.warning(self, "Weak Password", "Administrator password must be at least 8 characters.")
                return
            user = self.ed_admin_user.text().strip()
            info = self.sec.auth.create_account(
                user, pw, self.cmb_role.currentText(), enable_totp=self.chk_mfa.isChecked(), actor="setup_wizard"
            )
            self.created_account_info = info
            self.sec.cfg.current_admin = user

        prof_id = self.cmb_profile.currentData()
        if prof_id:
            self.sec.profiles.assign("organization", "default", str(prof_id))
        self.sec.set_state("dual_control_enabled", bool(self.chk_dual.isChecked()))
        self.sec.set_state("backup_dir", self.ed_backup_dir.text().strip())
        self.sec.set_state("management_enrollment_planned", bool(self.chk_console.isChecked()))
        self.sec.set_state("setup_completed", True)
        self.sec.audit.record("setup_wizard", "first_run_setup_completed", "security_setup", self.sec.cfg.endpoint_name)
        super().accept()
