"""Unified production security runtime wiring all Sprint 8 & enterprise modules cleanly."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Optional

from cybershield.assets.registry import AssetRegistry
from cybershield.core.config import AppConfig
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.integrity.change_management import ChangeManagement
from cybershield.integrity.coverage_matrix import compute_coverage_matrix
from cybershield.intelligence.policy_profiles import PolicyProfileManager
from cybershield.security.admin_auth import AdminAuthManager
from cybershield.security.app_integrity import verify_runtime_manifest
from cybershield.security.audit import AuditLogger
from cybershield.security.checkpoints import CheckpointManager
from cybershield.security.crypto import load_or_create_hmac_key, load_or_create_signing_keys
from cybershield.security.dual_control import DualControlManager
from cybershield.security.encrypted_backup import recovery_readiness_status
from cybershield.security.key_manager import KeyManager
from cybershield.security.policy_signing import SignedPolicyStore
from cybershield.security.self_diagnostics import build_security_self_diagnostics
from cybershield.services.scheduler import IntegrityScheduler


def detect_db_confidentiality() -> dict[str, Any]:
    """Honestly report live database encryption capability (never claims encryption if unavailable)."""
    sqlcipher_available = importlib.util.find_spec("sqlcipher3") is not None or importlib.util.find_spec("pysqlcipher3") is not None
    return {
        "live_db_encrypted": False,
        "sqlcipher_driver_available": sqlcipher_available,
        "backup_encryption": "AES-256-GCM (PBKDF2-HMAC-SHA256, 210,000 iterations)",
        "detail": (
            "Standard SQLite WAL (unencrypted at rest); SQLCipher driver detected (opt-in migration not enabled)."
            if sqlcipher_available
            else "Standard SQLite WAL (unencrypted at rest); SQLCipher driver not bundled. Use OS disk encryption (BitLocker/LUKS) + AES-256-GCM encrypted backups."
        ),
    }


class SecurityRuntime:
    """Single cohesive runtime coordinator shared by GUI, background agent, and mTLS console."""

    def __init__(
        self,
        cfg: AppConfig,
        db: Database,
        audit: Optional[AuditLogger] = None,
        *,
        endpoint_id: Optional[str] = None,
        portable_mode: bool = False,
        install_root: Optional[Path] = None,
    ) -> None:
        self.cfg = cfg
        self.db = db
        hmac_k = getattr(db, "_hmac_key", None) or load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key")
        self.audit = audit or AuditLogger(db, hmac_key=hmac_k)
        self.endpoint_id = endpoint_id or cfg.endpoint_name or "local"
        self.key_manager = KeyManager(cfg.keys_path, portable_mode=portable_mode)
        self.auth = AdminAuthManager(db=db, audit=self.audit)
        self.dual_control = DualControlManager(db, audit=self.audit)
        self.policy_store = SignedPolicyStore(db, audit=self.audit)
        self.checkpoints = CheckpointManager(db, self.endpoint_id, audit=self.audit)
        self.assets = AssetRegistry(db)
        self.profiles = PolicyProfileManager(db)
        self.changes = ChangeManagement(db)
        self.scheduler = IntegrityScheduler(db)
        self.session_token: Optional[str] = None
        self.install_root = install_root
        self.last_manifest_result: dict[str, Any] = verify_runtime_manifest(install_root)
        self._checkpoint_keys = load_or_create_signing_keys(cfg.keys_path, name="checkpoint_signing")

    @property
    def checkpoint_private_pem(self) -> bytes:
        return self._checkpoint_keys[0]

    @property
    def checkpoint_public_pem(self) -> bytes:
        return self._checkpoint_keys[1]

    def get_state(self, key: str, default: Any = None) -> Any:
        row = self.db.fetch_one("SELECT value_json FROM security_settings_state WHERE key = ?", (key,))
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except ValueError:
            return default

    def set_state(self, key: str, value: Any) -> None:
        self.db.execute(
            """
            INSERT INTO security_settings_state (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
            """,
            (key, json.dumps(value), utc_now_iso()),
        )

    def setup_completed(self) -> bool:
        return bool(self.get_state("setup_completed", False))

    def dual_control_enabled(self) -> bool:
        return bool(self.get_state("dual_control_enabled", False))

    def authorize(self, permission: str, *, token: Optional[str] = None) -> str:
        """Backend authorization boundary. Enforces RBAC once any account exists."""
        if not self.auth.has_any_account():
            return self.cfg.current_admin
        tok = token if token is not None else self.session_token
        acc = self.auth.require_permission(tok, permission)
        return acc.username

    def current_actor(self) -> str:
        if self.session_token:
            acc = self.auth.validate_session(self.session_token)
            if acc:
                return f"{acc.username} ({acc.role})"
        return f"{self.cfg.current_admin} (bootstrap)" if not self.auth.has_any_account() else "locked"

    def verify_manifest(self) -> dict[str, Any]:
        self.last_manifest_result = verify_runtime_manifest(self.install_root)
        status = self.last_manifest_result.get("status", "UNKNOWN")
        self.set_state("last_manifest_result", self.last_manifest_result)
        if status == "VERIFICATION_FAILED":
            self.audit.record("system", "app_integrity_failed", "application_manifest", str(self.last_manifest_result.get("root", "")), self.last_manifest_result)
        return self.last_manifest_result

    def diagnostics(self, *, cert_status: str = "NOT_CONFIGURED") -> list[dict[str, str]]:
        db_conf = detect_db_confidentiality()
        rec = recovery_readiness_status(self.db)
        latest_cp = self.checkpoints.latest()
        accounts = self.auth.list_accounts()
        any_mfa = any(a["mfa_enabled"] for a in accounts)
        enc_bak = self.db.fetch_scalar("SELECT COUNT(*) FROM backup_history WHERE encrypted = 1") > 0
        pol = self.policy_store.active_policy()
        m_status = str(self.last_manifest_result.get("status", "NOT_CONFIGURED"))
        pub_signed = bool(self.last_manifest_result.get("publisher_authenticated", False))
        return build_security_self_diagnostics(
            self.db,
            key_manager=self.key_manager,
            app_integrity_status=m_status,
            publisher_signed=pub_signed,
            mfa_enabled=any_mfa,
            admin_auth_configured=bool(accounts),
            dual_control_enabled=self.dual_control_enabled(),
            policy_verified=bool(pol),
            checkpoint_available=bool(latest_cp),
            checkpoint_external=bool(latest_cp and latest_cp["storage_mode"] in ("external_media", "console")),
            db_encrypted=bool(db_conf["live_db_encrypted"]),
            db_encryption_detail=str(db_conf["detail"]),
            backup_verified=bool(rec["ready"]),
            backup_encrypted=enc_bak,
            cert_status=cert_status,
        )

    def coverage_summary(self, states: dict[str, str]) -> dict[str, Any]:
        return compute_coverage_matrix(states, risk_score=0, evidence_confidence=0.8)
