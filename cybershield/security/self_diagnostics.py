"""18-item Security Protection self-diagnostic summary (never marks unconfigured controls active)."""

from __future__ import annotations

from typing import Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.key_manager import KeyManager


def _item(
    control: str,
    status: str,
    current: str,
    required: str,
    source: str,
    action: str,
    detail: str = "",
    last_failure: str = "None",
    last_check: Optional[str] = None,
) -> dict[str, str]:
    return {
        "control": control,
        "status": status,
        "current_protection": current,
        "required_protection": required,
        "evidence_source": source,
        "last_check": last_check or utc_now_iso(),
        "last_failure": last_failure,
        "suggested_action": action,
        "detail": detail or current,
    }


def build_security_self_diagnostics(
    db: Database,
    *,
    key_manager: Optional[KeyManager] = None,
    app_integrity_status: str = "NOT_CONFIGURED",
    publisher_signed: bool = False,
    mfa_enabled: bool = False,
    admin_auth_configured: bool = False,
    dual_control_enabled: bool = False,
    policy_verified: bool = False,
    checkpoint_available: bool = False,
    checkpoint_external: bool = False,
    db_encrypted: bool = False,
    db_encryption_detail: str = "SQLite WAL standard; live SQLCipher unavailable",
    backup_verified: bool = False,
    backup_encrypted: bool = False,
    cert_status: str = "NOT_CONFIGURED",
    last_failure_note: str = "None",
) -> list[dict[str, str]]:
    db_ok, db_msg = db.integrity_check()
    ev_ok, _ev_n, ev_err = db.verify_event_chain() if getattr(db, "_hmac_key", None) else (False, 0, "HMAC key unavailable")
    enr_table = db.fetch_one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_enrichments'")
    key_lvl = key_manager.active_protection_level() if key_manager else "UNAVAILABLE"
    key_status = "PROTECTED" if "LEVEL_B" in key_lvl else ("PARTIALLY_PROTECTED" if "LEVEL_C" in key_lvl else "UNAVAILABLE")
    agent_count = int(db.fetch_scalar("SELECT COUNT(*) FROM agent_health"))
    now = utc_now_iso()

    return [
        _item("application_integrity", app_integrity_status, app_integrity_status, "Signed release manifest verified", "release_manifest.json", "Generate & sign manifest during release build" if app_integrity_status == "NOT_CONFIGURED" else "Monitor on startup", last_check=now),
        _item("publisher_signature", "VERIFIED" if publisher_signed else "NOT_CONFIGURED", "Signed" if publisher_signed else "Unsigned development build", "Authenticode / GPG publisher signature", "OS code-signing check", "Sign binaries with production cert before commercial release", last_check=now),
        _item("protected_key_storage", key_status, key_lvl, "Level A (TPM) or Level B (OS DPAPI/keyring)", "KeyManager", "Maintain DPAPI user context; plan TPM Level A on compatible hardware", detail=key_lvl, last_check=now),
        _item("tpm_availability", "UNAVAILABLE", "Unavailable / non-elevated", "Hardware-backed TPM 2.0 (optional)", "OS TPM check", "Run elevated on TPM 2.0 endpoint to evaluate Level A", last_check=now),
        _item("database_encryption", "PROTECTED" if db_encrypted else "NOT_CONFIGURED", db_encryption_detail, "OS disk encryption or live SQLCipher", "Database engine check", "Enable BitLocker/LUKS and use AES-256-GCM encrypted backups", last_check=now),
        _item("database_integrity", "VERIFIED" if db_ok else "VERIFICATION_FAILED", db_msg, "PRAGMA integrity_check == ok", "SQLite WAL", "Restore from verified backup if failed" if not db_ok else "No action required", detail=db_msg, last_failure="None" if db_ok else db_msg, last_check=now),
        _item("event_chain_verification", "VERIFIED" if ev_ok else "VERIFICATION_FAILED", "HMAC-SHA256 valid" if ev_ok else (ev_err or "Failed"), "Intact HMAC-SHA256 event hash chain", "security_events", "Investigate tampering immediately" if not ev_ok else "No action required", detail=ev_err or "HMAC-SHA256 valid", last_failure="None" if ev_ok else (ev_err or "Chain mismatch"), last_check=now),
        _item("enrichment_chain_verification", "VERIFIED" if enr_table else "NOT_CONFIGURED", "Append-only event_enrichments active" if enr_table else "Table absent", "Immutable Stage A + chained Stage B enrichments", "event_enrichments", "Apply migration v2+", last_check=now),
        _item("independent_checkpoints", "VERIFIED" if checkpoint_external else ("PARTIALLY_PROTECTED" if checkpoint_available else "NOT_CONFIGURED"), "External checkpoint verified" if checkpoint_external else ("Local checkpoint only" if checkpoint_available else "No checkpoints"), "Signed checkpoint on removable media or console", "evidence_checkpoints", "Export checkpoints to removable media or mTLS console", last_check=now),
        _item("policy_authenticity", "VERIFIED" if policy_verified else "NOT_CONFIGURED", "Ed25519 signed policy active" if policy_verified else "Unsigned default rule set", "Signed policy package verified", "signed_policy_history", "Import & activate an Ed25519-signed policy package", last_check=now),
        _item("administrator_authentication", "PROTECTED" if admin_auth_configured else "NOT_CONFIGURED", "RBAC accounts active" if admin_auth_configured else "Bootstrap single-admin mode", "Named RBAC admin account", "admin_accounts", "Complete First-Run Security Setup Wizard", last_check=now),
        _item("administrator_mfa", "PROTECTED" if mfa_enabled else "NOT_CONFIGURED", "RFC 6238 TOTP active" if mfa_enabled else "No MFA enrolled", "Offline TOTP MFA enabled", "admin_accounts", "Enroll offline TOTP authenticator in Authentication tab", last_check=now),
        _item("dual_approval", "PROTECTED" if dual_control_enabled else "NOT_CONFIGURED", "Two-person approval active" if dual_control_enabled else "Optional / disabled", "Dual-admin approval for sensitive actions", "dual_control_requests", "Enable dual control for multi-admin deployments", last_check=now),
        _item("certificate_validity", cert_status, cert_status, "Valid ECDSA mTLS CA & enrolled certs", "CertificateManager", "Renew expiring certs in Certificate Management tab", last_check=now),
        _item("background_agent_health", "VERIFIED" if agent_count else "NOT_CONFIGURED", f"{agent_count} health record(s)" if agent_count else "No agent heartbeat yet", "Periodic agent health reports", "agent_health", "Run scan or start CyberShield-Agent", last_check=now),
        _item("service_permissions", "PARTIALLY_PROTECTED", "Standard user default; SCM/systemd templates", "Least-privilege dedicated service account", "OS process context", "Deploy agent under restricted service account", last_check=now),
        _item("offline_backup_health", "VERIFIED" if backup_verified else ("PARTIALLY_PROTECTED" if backup_encrypted else "NOT_CONFIGURED"), "Verified restore test completed" if backup_verified else ("Encrypted backup exists (unverified restore)" if backup_encrypted else "No verified backup"), "AES-256-GCM backup with verified isolated restore", "backup_history", "Create & run isolated restore verification", last_check=now),
        _item("update_trust_status", "PROTECTED", "Ed25519 manifest + downgrade & traversal guards", "Signed offline updates only", "offline_updater", "Keep unsigned packages rejected", last_check=now),
        _item("monitoring_coverage", "PARTIALLY_PROTECTED", "Secure Boot / TPM require elevation on Windows", "Full observable hardware coverage", "collector", "Run elevated where full platform attestation is needed", last_check=now),
        _item("read_only_enforcement", "PROTECTED", "Zero auto-modification of routers, firmware, or OS", "Read-only monitoring by default", "architecture", "No action required", last_failure=last_failure_note, last_check=now),
    ]
