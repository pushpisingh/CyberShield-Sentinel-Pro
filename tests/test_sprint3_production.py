"""Sprint 3 tests: diagnostics, acceptance wizard, drift history, correlation, health center, vault, passport PDF, and interactive GUI workflows."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.collectors.base import BaseHardwareCollector
from cybershield.collectors.windows.device_listener import WindowsDeviceListener
from cybershield.core.config import AppConfig
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.gui.main_window import MainWindow
from cybershield.hardware.acceptance_wizard import build_default_acceptance_suite, render_acceptance_markdown
from cybershield.integrity.drift_history import DriftHistoryManager
from cybershield.integrity.evidence_vault import EvidenceVault
from cybershield.intelligence.correlation_engine import CorrelationEngine
from cybershield.reports.passport_pdf import export_hardware_passport_pdf
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import generate_ed25519_keypair
from cybershield.services.agent import MonitoringAgent
from cybershield.services.health_center import build_health_report


def test_windows_listener_never_claims_verified_before_real_event():
    listener = WindowsDeviceListener(lambda n: None)
    diag = listener.diagnostics()
    assert diag["window_mode"] == "hidden_top_level"
    assert diag["verified_by_event"] is False
    assert diag["native_event_count"] == 0


def test_acceptance_wizard_defaults_to_pending():
    suite = build_default_acceptance_suite()
    assert len(suite) == 13
    assert all(r.status == "VALIDATION_PENDING" for r in suite)
    md = render_acceptance_markdown(suite)
    assert "VALIDATION_PENDING" in md and "USB flash drive" in md


def test_drift_history_correlation_health_vault_and_passport_pdf(tmp_path: Path):
    hmac_key = b"z" * 32
    db = Database(tmp_path / "s3.db", hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)

    # Drift history repeats increment count rather than duplicating rows
    dh = DriftHistoryManager(db)
    d1 = dh.record_drift("EP1", "RAM", "serial", original_approved="R1", previous_observed="R1", current_observed="R2", classification="Replaced")
    d2 = dh.record_drift("EP1", "RAM", "serial", original_approved="R1", previous_observed="R1", current_observed="R2", classification="Replaced")
    assert d1 == d2
    assert dh.list_drift("EP1")[0]["repeat_count"] == 2

    # Cross-endpoint movement & incident correlation
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP1', 'EP1', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP2', 'EP2', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, serial_number, approval_status, first_observed, last_observed) VALUES ('u1', 'EP1', 'USB Drive', 'usb_storage', 'SN-MOVE-1', 'approved', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, serial_number, approval_status, first_observed, last_observed) VALUES ('u2', 'EP2', 'USB Drive', 'usb_storage', 'SN-MOVE-1', 'unreviewed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    db.append_event("ev1", "DEVICE_CONNECTED", "EP1", "USB in", timestamp=utc_now_iso())
    db.append_event("ev2", "NETWORK_ADAPTER_ADDED", "EP1", "USB NIC added", timestamp=utc_now_iso())
    db.append_event("ev3", "ROUTER_CONFIGURATION_CHANGED", "EP1", "DNS changed", timestamp=utc_now_iso())
    db.append_event("ev4", "MONITORING_GAP", "EP1", "Log gap", timestamp=utc_now_iso())

    corr = CorrelationEngine(db)
    moved = corr.detect_cross_endpoint_movement()
    assert len(moved) == 1 and moved[0]["serial_number"] == "SN-MOVE-1" and moved[0]["requires_admin_confirmation"] is True
    cases = corr.correlate_incidents(persist_cases=True)
    assert len(cases) >= 2
    assert db.fetch_scalar("SELECT COUNT(*) FROM investigation_cases") >= 2

    # Monitoring Health Center (16 components)
    health = build_health_report(db, listener_diagnostics={"listener_registered": True, "listener_running": True, "verified_by_event": False})
    assert len(health) == 16
    usb_row = next(h for h in health if h["component"] == "usb_listener")
    assert usb_row["status"] == "Never verified"

    # Evidence Vault
    vault = EvidenceVault(db, tmp_path / "vault", audit=audit)
    photo = tmp_path / "chassis.jpg"
    photo.write_bytes(b"\xff\xd8\xff\xe0FAKEJPEG")
    meta = vault.store_file(photo, evidence_type="photograph", asset_uuid="u1", description="Tamper seal")
    assert vault.verify_integrity(meta["evidence_uuid"])[0] is True
    Path(meta["stored_path"]).write_bytes(b"TAMPERED")
    assert vault.verify_integrity(meta["evidence_uuid"])[0] is False
    bad_file = tmp_path / "script.bat"
    bad_file.write_text("@echo hi", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsupported evidence"):
        vault.store_file(bad_file)

    # PDF Hardware Digital Passport export
    pdf_out = export_hardware_passport_pdf(db, "u1", tmp_path / "passport.pdf")
    assert pdf_out.exists() and pdf_out.stat().st_size > 500
    db.close()


def test_interactive_gui_workflows(qtbot, tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="WF-HOST")
    hmac_key = b"w" * 32
    db = Database(cfg.db_path, hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    agent = MonitoringAgent(cfg, db, collector=BaseHardwareCollector("WF-HOST"))
    agent.run_once()
    win = MainWindow(cfg, db, agent, audit, signing_keys=generate_ed25519_keypair(), auto_scan=False)
    qtbot.addWidget(win)

    # Search filter across hardware/events
    win.search_box.setText("CPU")
    win.nav_list.setCurrentRow(2)
    win.search_box.setText("")

    # Approve baseline directly & run matrix comparison
    rec = win.baselines.create_and_approve_baseline("WF-HOST", approved_by="qa-admin")
    assert rec.version == 1
    win.nav_list.setCurrentRow(8)
    win._run_baseline_comparison()
    assert win.tbl_matrix.rowCount() == 12

    # Router registration + golden config import + diff via manager
    r_id = win.infra.register_asset("Office Router", asset_type="router", management_ip="192.168.1.1")
    win.infra.import_config(r_id, raw_text='{"dns":["1.1.1.1"],"remote_admin":false}', set_as_baseline=True, approved_by="qa-admin")
    win.infra.import_config(r_id, raw_text='{"dns":["9.9.9.9"],"remote_admin":true}', set_as_baseline=False)
    win.nav_list.setCurrentRow(5)
    assert win.tbl_router_diffs.rowCount() >= 2

    # Toggle policy rule & refresh timeline & backup
    win.nav_list.setCurrentRow(15)
    win.tbl_rules.selectRow(0)
    win._toggle_rule()
    win.nav_list.setCurrentRow(16)
    win.cmb_timeline_period.setCurrentText("today")
    assert win.tbl_sessions.rowCount() >= 1
    win.nav_list.setCurrentRow(18)
    win._refresh_reports()
    win.nav_list.setCurrentRow(19)
    win._refresh_health()
    win.close()
    db.close()
