"""RC17 tests: SYS002 open-alert deduplication and checkbox / Select All / bulk actions on Alerts & Approvals."""

from __future__ import annotations

import os
from pathlib import Path

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult
from cybershield.core.config import AppConfig
from cybershield.core.constants import Certainty
from cybershield.database.connection import Database
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.models.schemas import ObservationEvent
from cybershield.services.agent import MonitoringAgent


class _EmptyCol(BaseHardwareCollector):
    def collect(self) -> CollectionResult:
        return CollectionResult(active_sources=["fixture"])


def test_sys002_deduplicates_while_open_alert_exists(tmp_path: Path):
    db = Database(tmp_path / "sys002.db", hmac_key=b"7" * 32)
    try:
        rules = RuleEngine(db)
        ev1 = ObservationEvent(
            event_type="MONITORING_GAP", endpoint_id="EP1", asset_name="tpm",
            certainty=Certainty.UNAVAILABLE.value, source="tpm", summary="TPM unavailable",
            details={"reason": "coverage_gap"},
        )
        ev2 = ObservationEvent(
            event_type="MONITORING_GAP", endpoint_id="EP1", asset_name="tpm",
            certainty=Certainty.UNAVAILABLE.value, source="tpm", summary="TPM unavailable again",
            details={"reason": "coverage_gap"},
        )
        ev_sb = ObservationEvent(
            event_type="MONITORING_GAP", endpoint_id="EP1", asset_name="secure_boot",
            certainty=Certainty.UNAVAILABLE.value, source="secure_boot", summary="Secure Boot unavailable",
            details={"reason": "coverage_gap"},
        )
        rules.evaluate_event(ev1, create_alerts=True)
        # Clear in-memory cooldown to simulate next hourly scan or app restart!
        rules._last_fired.clear()
        rules.evaluate_event(ev2, create_alerts=True)
        rules.evaluate_event(ev_sb, create_alerts=True)
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_alerts WHERE rule_id='SYS002' AND asset_name='tpm'") == 1
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_alerts WHERE rule_id='SYS002' AND asset_name='secure_boot'") == 1
    finally:
        db.close()


def test_bulk_checkboxes_select_all_and_bulk_actions(tmp_path: Path):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    from cybershield.gui.main_window import MainWindow, _checked_or_selected_ids, _set_all_row_checks
    from cybershield.security.audit import AuditLogger

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(data_dir=str(tmp_path / "rc17_bulk"), endpoint_name="RC17-EP", notifications_enabled=False)
    db = Database(cfg.db_path, hmac_key=b"7" * 32)
    audit = AuditLogger(db, hmac_key=b"7" * 32)
    agent = MonitoringAgent(cfg, db, collector=_EmptyCol("RC17-EP"), enable_native_listener=False)
    win = MainWindow(cfg, db, agent, audit, auto_scan=False)
    try:
        db.execute("INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES ('RC17-EP', 'RC17-EP', '2026-01-01T00:00:00Z')")
        for i in range(3):
            db.execute(
                "INSERT INTO hardware_devices (device_uuid, endpoint_id, name, instance_id, hardware_class, bus_type, first_observed, last_observed, connected, approval_status) "
                "VALUES (?, 'RC17-EP', ?, ?, 'usb_composite', 'USB', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 'unreviewed')",
                (f"dev-{i}", f"USB Device {i}", f"USB\\VID_1111&PID_000{i}\\SER{i}"),
            )
        for aid, sev in (("a-low", "Low"), ("a-info", "Informational"), ("a-med", "Medium")):
            db.execute(
                "INSERT INTO security_alerts (alert_uuid, rule_id, title, asset_name, endpoint_id, description, evidence_source, certainty, severity, risk_score, confidence, recommended_action, status, created_at, updated_at) "
                "VALUES (?, 'HW002', 'Test Alert', 'dev', 'RC17-EP', 'desc', 'test', 'verified_fact', ?, 40, 'medium', 'act', 'open', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (aid, sev),
            )

        # Device Approvals bulk Select All -> Approve Selected
        win._refresh_approvals()
        assert win.tbl_approvals.rowCount() == 3
        _set_all_row_checks(win.tbl_approvals, True)
        assert len(_checked_or_selected_ids(win.tbl_approvals)) == 3
        win._set_device_approval("approved")
        assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices WHERE approval_status='approved'") == 3

        # Security Alerts defaults to Open Alerts Only -> Resolve All Low/Info preserves ONLY Medium!
        win._refresh_alerts()
        assert win.tbl_alerts.rowCount() == 3
        win._resolve_low_info_alerts()
        assert db.fetch_scalar("SELECT status FROM security_alerts WHERE alert_uuid='a-low'") == "resolved"
        assert db.fetch_scalar("SELECT status FROM security_alerts WHERE alert_uuid='a-info'") == "resolved"
        assert db.fetch_scalar("SELECT status FROM security_alerts WHERE alert_uuid='a-med'") == "open"

        # Open Alerts Only view shows ONLY the 1 remaining open alert; Resolved / History shows the 2 solved ones!
        win._refresh_alerts()
        assert win.tbl_alerts.rowCount() == 1
        win.cmb_alert_filter.setCurrentIndex(2)  # Resolved / History
        assert win.tbl_alerts.rowCount() == 2
        win.cmb_alert_filter.setCurrentIndex(0)  # back to Open Alerts Only

        # Checkbox on remaining Medium alert -> Resolve Selected
        win._refresh_alerts()
        for r in range(win.tbl_alerts.rowCount()):
            if win.tbl_alerts.item(r, 0).data(Qt.UserRole) == "a-med":
                win.tbl_alerts.item(r, 0).setCheckState(Qt.Checked)
        win._update_alert_status("resolved")
        assert db.fetch_scalar("SELECT status FROM security_alerts WHERE alert_uuid='a-med'") == "resolved"
        win._refresh_alerts()
        assert win.tbl_alerts.rowCount() == 0
        app.processEvents()
    finally:
        win.close()
        agent.stop()
        db.close()
