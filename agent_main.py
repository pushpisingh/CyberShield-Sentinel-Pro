"""CyberShield Sentinel Pro — GUI-independent headless background monitoring agent."""

from __future__ import annotations

import signal
import sys
import time

from cybershield.core.config import load_config
from cybershield.core.logging_config import setup_logging
from cybershield.database.connection import Database
from cybershield.security.audit import AuditLogger
from cybershield.security.authentication import generate_ipc_token
from cybershield.security.crypto import load_or_create_hmac_key
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent
from cybershield.services.local_ipc import LocalIPCServer


def _restore_acceptance_controller(db: Database, agent: MonitoringAgent) -> tuple[object | None, str | None]:
    """Restore an unfinished saved acceptance run for this endpoint without silently starting a fresh run (F27)."""
    from cybershield.hardware.acceptance_wizard import AcceptanceWizardController, _TERMINAL_STATUSES

    prog_path = agent.cfg.data_path / "acceptance_progress.json"
    if not prog_path.is_file():
        return None, "NO_SAVED_RUN"
    ctrl = AcceptanceWizardController(prog_path)
    if ctrl.last_load_error:
        return None, f"CORRUPT_PROGRESS: {ctrl.last_load_error}"
    if ctrl.endpoint_id and ctrl.endpoint_id != agent.endpoint_id:
        return None, f"ENDPOINT_MISMATCH: saved={ctrl.endpoint_id} current={agent.endpoint_id}"
    if not ctrl.active_category or ctrl.active_category not in ctrl.records:
        return None, "NO_UNFINISHED_RUN"
    rec = ctrl.records[ctrl.active_category]
    if ctrl.awaiting_action == "complete" or rec.status in _TERMINAL_STATUSES:
        return ctrl, "RUN_ALREADY_COMPLETE"
    reconcile = ctrl.reconcile_with_db(db, expected_endpoint_id=agent.endpoint_id)
    if not reconcile.get("ok"):
        return ctrl, str(reconcile.get("reason") or "RESTART_EVIDENCE_INVALID")
    if not ctrl.endpoint_id:
        ctrl.endpoint_id = agent.endpoint_id
    return ctrl, None


def build_agent_ipc_handler(db: Database, agent: MonitoringAgent, sec_runtime: SecurityRuntime):
    """Build authenticated loopback IPC handler with backend RBAC enforcement when accounts exist."""

    def handle_ipc(msg: dict) -> dict:
        cmd = msg.get("command")
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        session_tok = payload.get("session_token") or msg.get("session_token")

        if cmd == "ping":
            return {
                "ok": True,
                "endpoint": agent.endpoint_id,
                "last_scan_at": agent.last_scan_at,
                "manifest_status": sec_runtime.last_manifest_result.get("status"),
                "monitoring_status": agent.monitoring_status(),
            }
        if cmd == "monitoring_status":
            return {"ok": True, "monitoring_status": agent.monitoring_status()}
        if cmd == "acceptance_start":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
            cat = str(payload.get("category") or "USB flash drive")
            cycles = int(payload.get("cycles") or 20)
            mode = str(payload.get("mode") or "physical")
            ctrl = AcceptanceWizardController(
                agent.cfg.data_path / "acceptance_progress.json",
                target_cycles=cycles,
                endpoint_id=agent.endpoint_id,
            )
            inv_n = int(db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"))
            ctrl.start_session(cat, inv_n, target_cycles=cycles, mode=mode)
            agent.attach_acceptance_controller(ctrl)
            return {"ok": True, "acceptance": ctrl.status_snapshot(), "monitoring_status": agent.monitoring_status()}
        if cmd == "acceptance_status":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            ctrl = getattr(agent, "_acceptance_controller", None)
            if ctrl is None:
                restored, err = _restore_acceptance_controller(db, agent)
                return {
                    "ok": True,
                    "acceptance": restored.status_snapshot() if restored else None,
                    "restore_status": err or "available_to_resume",
                    "monitoring_status": agent.monitoring_status(),
                }
            return {"ok": True, "acceptance": ctrl.status_snapshot(), "monitoring_status": agent.monitoring_status()}
        if cmd == "acceptance_pause":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            ctrl = getattr(agent, "_acceptance_controller", None)
            if ctrl is None:
                return {"ok": False, "error": "NO_ACTIVE_RUN", "monitoring_status": agent.monitoring_status()}
            ctrl.pause()
            return {"ok": True, "acceptance": ctrl.status_snapshot(), "monitoring_status": agent.monitoring_status()}
        if cmd == "acceptance_resume":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            ctrl = getattr(agent, "_acceptance_controller", None)
            restored_flag = False
            if ctrl is None:
                ctrl, err = _restore_acceptance_controller(db, agent)
                if err is not None:
                    return {
                        "ok": False,
                        "error": err,
                        "acceptance": ctrl.status_snapshot() if ctrl else None,
                        "monitoring_status": agent.monitoring_status(),
                    }
                agent.attach_acceptance_controller(ctrl)
                restored_flag = True
            ctrl.resume()
            return {
                "ok": True,
                "restored": restored_flag,
                "acceptance": ctrl.status_snapshot(),
                "monitoring_status": agent.monitoring_status(),
            }
        if cmd == "acceptance_stop":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            ctrl = getattr(agent, "_acceptance_controller", None)
            snap = None
            if ctrl:
                ctrl.cancel_active_session()
                snap = ctrl.status_snapshot()
            agent.attach_acceptance_controller(None)
            return {"ok": True, "acceptance": snap, "stopped": True, "monitoring_status": agent.monitoring_status()}
        if cmd == "acceptance_retry":
            try:
                sec_runtime.authorize("approve_hardware", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            ctrl = getattr(agent, "_acceptance_controller", None)
            if ctrl is None:
                return {"ok": False, "error": "No active acceptance run."}
            ctrl.restart_failed_cycle()
            return {"ok": True, "acceptance": ctrl.status_snapshot(), "monitoring_status": agent.monitoring_status()}
        if cmd == "stats":
            return {
                "ok": True,
                "devices": db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"),
                "events": db.fetch_scalar("SELECT COUNT(*) FROM security_events"),
                "open_alerts": db.fetch_scalar("SELECT COUNT(*) FROM security_alerts WHERE status='open'"),
            }
        if cmd == "security_diagnostics":
            try:
                sec_runtime.authorize("view_audit", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            return {
                "ok": True,
                "manifest": sec_runtime.last_manifest_result,
                "key_protection": sec_runtime.key_manager.status_summary(),
                "diagnostics": sec_runtime.diagnostics(),
            }
        if cmd == "verify_integrity":
            try:
                sec_runtime.authorize("view_audit", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "manifest": sec_runtime.verify_manifest()}
        if cmd == "create_checkpoint":
            try:
                actor = sec_runtime.authorize("manage_backups", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            env = sec_runtime.checkpoints.record_checkpoint(
                sec_runtime.checkpoint_private_pem,
                storage_mode="local",
                policy_version=sec_runtime.policy_store.active_version(),
                actor=actor,
            )
            return {"ok": True, "checkpoint_seq": env["checkpoint"]["checkpoint_seq"]}
        if cmd == "policy_status":
            return {
                "ok": True,
                "active_policy_version": sec_runtime.policy_store.active_version(),
                "active_policy": sec_runtime.policy_store.active_policy(),
            }
        if cmd == "scan_now":
            try:
                sec_runtime.authorize("view_inventory", token=session_tok)
            except PermissionError as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "result": agent.run_once()}
        return {"ok": False, "error": f"Unknown command: {cmd}"}

    return handle_ipc


def main() -> int:
    cfg = load_config()
    logger = setup_logging(cfg, name="cybershield.agent")
    hmac_key = load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key")
    db = Database(cfg.db_path, hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    sec_runtime = SecurityRuntime(cfg, db, audit, endpoint_id=cfg.endpoint_name)
    agent = MonitoringAgent(cfg, db, enable_native_listener=True, deployment_role="agent")

    token_file = cfg.keys_path / "ipc.token"
    token = generate_ipc_token()
    token_file.write_text(token, encoding="utf-8")

    # Initial manifest check + startup checkpoint (outside native hot path)
    m_res = sec_runtime.last_manifest_result
    logger.info("Agent manifest verification: %s", m_res.get("status"))
    if m_res.get("status") == "VERIFICATION_FAILED":
        logger.warning("Application integrity failure detected: %s", m_res)
    sec_runtime.checkpoints.record_checkpoint(
        sec_runtime.checkpoint_private_pem,
        storage_mode="local",
        policy_version=sec_runtime.policy_store.active_version(),
        monitoring_health="starting",
        actor="agent",
    )

    ipc = LocalIPCServer(cfg.ipc_host, cfg.ipc_port, token, build_agent_ipc_handler(db, agent, sec_runtime))
    ipc.start()
    agent.start()
    logger.warning(
        "CyberShield Sentinel Pro background agent running on %s (IPC %s:%s)",
        agent.endpoint_id, cfg.ipc_host, ipc.port,
    )

    running = True

    def _stop(_sig, _frame) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    try:
        while running:
            time.sleep(0.5)
    finally:
        agent.stop()
        ipc.stop()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
