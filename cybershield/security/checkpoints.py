"""Independent authenticated evidence checkpoints (standalone, removable media, or console)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from cybershield import __version__
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.crypto import canonical_json, sign_payload, verify_signature


def create_evidence_checkpoint(
    db: Database,
    endpoint_id: str,
    private_pem: bytes,
    *,
    seq: int = 1,
    app_version: str = __version__,
    storage_mode: str = "local",
    policy_version: int = 0,
    monitoring_health: str = "unknown",
    output_path: Optional[Path] = None,
) -> dict[str, Any]:
    ev_count = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events"))
    enr_count = 0
    if db.fetch_one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_enrichments'"):
        enr_count = int(db.fetch_scalar("SELECT COUNT(*) FROM event_enrichments"))
    last_ev = db.fetch_one("SELECT id, record_hash FROM security_events ORDER BY id DESC LIMIT 1")
    last_enr = db.fetch_one("SELECT id FROM event_enrichments ORDER BY id DESC LIMIT 1") if enr_count else None
    last_base = db.fetch_scalar("SELECT MAX(version) FROM trusted_baselines WHERE is_active = 1", default=0)
    ev_ok, _, _ = db.verify_event_chain() if getattr(db, "_hmac_key", None) else (False, 0, "no_key")

    body = {
        "endpoint_id": endpoint_id,
        "checkpoint_seq": int(seq),
        "storage_mode": storage_mode,
        "event_count": ev_count,
        "enrichment_count": enr_count,
        "last_event_id": last_ev["id"] if last_ev else 0,
        "last_event_hash": last_ev["record_hash"] if last_ev else None,
        "last_enrichment_id": last_enr["id"] if last_enr else 0,
        "event_integrity_ok": bool(ev_ok),
        "active_policy_version": int(policy_version),
        "active_baseline_version": int(last_base or 0),
        "monitoring_health": monitoring_health,
        "app_version": app_version,
        "created_at": utc_now_iso(),
    }
    sig = sign_payload(private_pem, canonical_json(body))
    envelope = {"checkpoint": body, "signature": sig}
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return envelope


def verify_checkpoint_against_db(
    db: Database,
    envelope: dict[str, Any],
    trusted_public_pem: bytes,
) -> dict[str, Any]:
    """Compare signed checkpoint against current database state to detect event rollback/loss."""
    body = envelope.get("checkpoint")
    sig = envelope.get("signature")
    if not isinstance(body, dict) or not isinstance(sig, str):
        return {"status": "VERIFICATION_FAILED", "reason": "Malformed checkpoint"}
    if not verify_signature(trusted_public_pem, canonical_json(body), sig):
        return {"status": "VERIFICATION_FAILED", "reason": "Invalid checkpoint signature"}

    cur_count = int(db.fetch_scalar("SELECT COUNT(*) FROM security_events"))
    expected_min = int(body.get("event_count", 0))
    storage_mode = str(body.get("storage_mode", "local"))
    if cur_count < expected_min:
        return {
            "status": "VERIFICATION_FAILED",
            "reason": f"Possible rollback detected: DB has {cur_count} events, checkpoint recorded {expected_min}.",
            "recorded_events": expected_min,
            "current_events": cur_count,
            "storage_mode": storage_mode,
        }
    return {
        "status": "VERIFIED",
        "recorded_events": expected_min,
        "current_events": cur_count,
        "storage_mode": storage_mode,
        "independent_external": storage_mode in ("external_media", "console"),
        "limitation": (
            "Stored externally; independent rollback detection supported."
            if storage_mode in ("external_media", "console")
            else "Local checkpoint only: cannot alone prevent rollback by an administrator with full access to both DB and checkpoint storage."
        ),
    }


class CheckpointManager:
    """Persists, creates, and verifies checkpoint history in SQLite."""

    def __init__(self, db: Database, endpoint_id: str, audit: Any = None) -> None:
        self.db = db
        self.endpoint_id = endpoint_id
        self.audit = audit

    def next_seq(self) -> int:
        cur = self.db.fetch_scalar(
            "SELECT MAX(checkpoint_seq) FROM evidence_checkpoints WHERE endpoint_id = ?",
            (self.endpoint_id,),
            default=0,
        )
        return int(cur or 0) + 1

    def record_checkpoint(
        self,
        private_pem: bytes,
        *,
        storage_mode: str = "local",
        output_path: Optional[Path] = None,
        policy_version: int = 0,
        monitoring_health: str = "healthy",
        actor: str = "agent",
    ) -> dict[str, Any]:
        seq = self.next_seq()
        env = create_evidence_checkpoint(
            self.db,
            self.endpoint_id,
            private_pem,
            seq=seq,
            storage_mode=storage_mode,
            policy_version=policy_version,
            monitoring_health=monitoring_health,
            output_path=output_path,
        )
        body = env["checkpoint"]
        self.db.execute(
            """
            INSERT INTO evidence_checkpoints
                (checkpoint_seq, endpoint_id, storage_mode, location, event_count, enrichment_count,
                 policy_version, baseline_version, app_version, monitoring_health,
                 payload_json, signature, verified_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'created', ?)
            """,
            (
                seq, self.endpoint_id, storage_mode, str(output_path) if output_path else "internal_db",
                body["event_count"], body["enrichment_count"], body["active_policy_version"],
                body["active_baseline_version"], body["app_version"], body["monitoring_health"],
                json.dumps(body), env["signature"], body["created_at"],
            ),
        )
        if self.audit:
            self.audit.record(actor, "checkpoint_created", "evidence_checkpoint", f"{self.endpoint_id}:{seq}", {"mode": storage_mode, "events": body["event_count"]})
        return env

    def latest(self) -> Optional[dict[str, Any]]:
        row = self.db.fetch_one(
            "SELECT * FROM evidence_checkpoints WHERE endpoint_id = ? ORDER BY checkpoint_seq DESC LIMIT 1",
            (self.endpoint_id,),
        )
        return dict(row) if row else None

    def list_checkpoints(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            "SELECT checkpoint_seq, endpoint_id, storage_mode, location, event_count, enrichment_count, policy_version, baseline_version, app_version, monitoring_health, verified_status, created_at FROM evidence_checkpoints ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in rows]

    def verify_latest(self, trusted_public_pem: bytes) -> dict[str, Any]:
        row = self.latest()
        if not row:
            return {"status": "NOT_CONFIGURED", "reason": "No checkpoints recorded yet."}
        env = {"checkpoint": json.loads(row["payload_json"]), "signature": row["signature"]}
        res = verify_checkpoint_against_db(self.db, env, trusted_public_pem)
        self.db.execute(
            "UPDATE evidence_checkpoints SET verified_status = ? WHERE id = ?",
            (res["status"], row["id"]),
        )
        return res
