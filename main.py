"""CyberShield Sentinel Pro — Desktop GUI entrypoint."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from cybershield import __app_name__, __organization__
from cybershield.core.config import load_config
from cybershield.core.logging_config import setup_logging
from cybershield.database.connection import Database
from cybershield.gui.main_window import MainWindow
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import load_or_create_hmac_key, load_or_create_signing_keys
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent
from cybershield.services.local_ipc import send_ipc_command


def _external_agent_active(cfg) -> bool:
    """Avoid starting a duplicate collector when a background agent is already responding on loopback IPC."""
    tok_path = cfg.keys_path / "ipc.token"
    if not tok_path.exists():
        return False
    try:
        tok = tok_path.read_text(encoding="utf-8").strip()
        resp = send_ipc_command(cfg.ipc_host, cfg.ipc_port, tok, "ping", timeout=0.6)
        return bool(resp.get("ok"))
    except Exception:
        return False


def main() -> int:
    cfg = load_config()
    setup_logging(cfg, name="cybershield.gui")
    hmac_key = load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key")
    signing_keys = load_or_create_signing_keys(cfg.keys_path, name="baseline_signing")

    db = Database(cfg.db_path, hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    sec_runtime = SecurityRuntime(cfg, db, audit, endpoint_id=cfg.endpoint_name)

    ext_agent = _external_agent_active(cfg)
    role = "managed_gui" if ext_agent else ("portable" if cfg.deployment_mode == "portable_audit" else "standalone")
    agent = MonitoringAgent(cfg, db, enable_native_listener=(not ext_agent), deployment_role=role)

    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setOrganizationName(__organization__)

    win = MainWindow(
        cfg, db, agent, audit, signing_keys=signing_keys,
        auto_scan=(not ext_agent), security_runtime=sec_runtime,
    )
    if not ext_agent:
        agent.start()
    win.show()
    code = app.exec()
    agent.stop()
    db.close()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
