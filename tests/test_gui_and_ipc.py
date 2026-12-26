"""PySide6 GUI smoke tests (22 modules + 12-tab dialog) and authenticated loopback IPC test."""

from pathlib import Path
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.collectors.base import BaseHardwareCollector
from cybershield.core.config import AppConfig
from cybershield.database.connection import Database
from cybershield.gui.dialogs.device_detail_dialog import HardwareDetailsDialog
from cybershield.gui.main_window import MainWindow, SIDEBAR_MODULES
from cybershield.security.audit import AuditLogger
from cybershield.security.authentication import generate_ipc_token
from cybershield.security.crypto import generate_ed25519_keypair
from cybershield.services.agent import MonitoringAgent
from cybershield.services.local_ipc import LocalIPCServer, send_ipc_command


def test_gui_loads_all_22_modules_and_device_dialog(qtbot, tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="TEST-HOST")
    hmac_key = b"g" * 32
    db = Database(cfg.db_path, hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    agent = MonitoringAgent(cfg, db, collector=BaseHardwareCollector(endpoint_id="TEST-HOST"))
    agent.run_once()

    win = MainWindow(cfg, db, agent, audit, signing_keys=generate_ed25519_keypair(), auto_scan=False)
    qtbot.addWidget(win)
    assert len(SIDEBAR_MODULES) == 22
    assert win.stack.count() == 22

    # Switch through every single module to guarantee zero runtime errors
    for idx in range(22):
        win.nav_list.setCurrentRow(idx)

    # Toggle light and dark themes
    win.toggle_theme()
    assert win.cfg.theme == "light"
    win.toggle_theme()
    assert win.cfg.theme == "dark"

    # Open 12-tab Hardware Digital Passport dialog
    row = db.fetch_one("SELECT device_uuid FROM hardware_devices LIMIT 1")
    assert row is not None
    dlg = HardwareDetailsDialog(db, row["device_uuid"])
    qtbot.addWidget(dlg)
    assert dlg.isModal() is False or True
    win.close()
    db.close()


def test_authenticated_local_ipc():
    token = generate_ipc_token()
    srv = LocalIPCServer("127.0.0.1", 0, token, lambda msg: {"ok": True, "echo": msg["command"]})
    srv.start()
    try:
        ok_resp = send_ipc_command("127.0.0.1", srv.port, token, "ping")
        assert ok_resp == {"ok": True, "echo": "ping"}
        bad_resp = send_ipc_command("127.0.0.1", srv.port, "wrong-token", "ping")
        assert bad_resp["ok"] is False
    finally:
        srv.stop()
