"""Ed25519-signed security policy packages preserving last-known-trusted policy on error."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.security.crypto import canonical_json, compute_sha256, sign_payload, verify_signature

SUPPORTED_POLICY_SCHEMA = 1


def sign_policy_package(
    organization: str,
    policy_content: dict[str, Any],
    approved_by: str,
    private_pem: bytes,
    *,
    version: int = 1,
    scope: str = "organization",
    superseded_version: Optional[int] = None,
) -> dict[str, Any]:
    digest = compute_sha256(canonical_json(policy_content))
    pkg = {
        "schema_version": SUPPORTED_POLICY_SCHEMA,
        "policy_uuid": str(uuid.uuid4()),
        "organization": organization,
        "version": int(version),
        "scope": scope,
        "approved_by": approved_by,
        "created_at": utc_now_iso(),
        "superseded_version": superseded_version,
        "content_digest": digest,
        "content": policy_content,
    }
    sig = sign_payload(private_pem, canonical_json(pkg))
    return {"package": pkg, "signature": sig}


def verify_policy_package(
    envelope: dict[str, Any],
    trusted_public_pem: bytes,
    *,
    min_version: int = 1,
) -> tuple[bool, str, Optional[dict[str, Any]]]:
    """Validate policy signature, schema version, downgrade rule, and content digest."""
    pkg = envelope.get("package")
    sig = envelope.get("signature")
    if not isinstance(pkg, dict) or not isinstance(sig, str):
        return False, "Malformed policy package", None
    if not verify_signature(trusted_public_pem, canonical_json(pkg), sig):
        return False, "Invalid policy signature", None
    if pkg.get("schema_version") != SUPPORTED_POLICY_SCHEMA:
        return False, f"Unsupported policy schema version: {pkg.get('schema_version')}", None
    if int(pkg.get("version", 0)) < min_version:
        return False, f"Policy downgrade rejected (v{pkg.get('version')} < v{min_version})", None
    expected_digest = compute_sha256(canonical_json(pkg.get("content") or {}))
    if expected_digest != pkg.get("content_digest"):
        return False, "Policy content digest mismatch", None
    return True, "Policy verified", pkg


class SignedPolicyStore:
    """SQLite-backed signed policy activation preserving the last known trusted policy on rejection."""

    def __init__(self, db: Any, audit: Any = None) -> None:
        self.db = db
        self.audit = audit

    def active_policy(self) -> Optional[dict[str, Any]]:
        row = self.db.fetch_one(
            "SELECT * FROM signed_policy_history WHERE status = 'active' ORDER BY version DESC, id DESC LIMIT 1"
        )
        return dict(row) if row else None

    def active_version(self) -> int:
        cur = self.active_policy()
        return int(cur["version"]) if cur else 0

    def import_and_activate(
        self,
        envelope: dict[str, Any],
        trusted_public_pem: bytes,
        *,
        actor: str = "system",
    ) -> tuple[bool, str]:
        cur_v = self.active_version()
        min_v = cur_v + 1 if cur_v > 0 else 1
        ok, msg, pkg = verify_policy_package(envelope, trusted_public_pem, min_version=min_v)
        now = utc_now_iso()
        raw_pkg = envelope.get("package") if isinstance(envelope.get("package"), dict) else {}
        sig = str(envelope.get("signature") or "")

        if not ok or pkg is None:
            # Record rejection WITHOUT disabling or replacing active trusted policy
            self.db.execute(
                """
                INSERT INTO signed_policy_history
                    (policy_uuid, version, organization, scope, approved_by, content_digest,
                     signature, content_json, status, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'rejected', ?, ?)
                """,
                (
                    str(raw_pkg.get("policy_uuid") or uuid.uuid4()),
                    int(raw_pkg.get("version") or 0),
                    str(raw_pkg.get("organization") or "unknown"),
                    str(raw_pkg.get("scope") or "unknown"),
                    str(raw_pkg.get("approved_by") or "unknown"),
                    str(raw_pkg.get("content_digest") or ""),
                    sig,
                    json.dumps(raw_pkg.get("content") or {}),
                    msg,
                    now,
                ),
            )
            if self.audit:
                self.audit.record(actor, "policy_rejected", "signed_policy", str(raw_pkg.get("policy_uuid") or ""), {"reason": msg})
            return False, msg

        self.db.execute("UPDATE signed_policy_history SET status = 'superseded' WHERE status = 'active'")
        self.db.execute(
            """
            INSERT INTO signed_policy_history
                (policy_uuid, version, organization, scope, approved_by, content_digest,
                 signature, content_json, status, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 'verified', ?)
            """,
            (
                pkg["policy_uuid"],
                int(pkg["version"]),
                pkg["organization"],
                pkg["scope"],
                pkg["approved_by"],
                pkg["content_digest"],
                sig,
                json.dumps(pkg["content"]),
                now,
            ),
        )
        if self.audit:
            self.audit.record(actor, "policy_activated", "signed_policy", pkg["policy_uuid"], {"version": pkg["version"], "scope": pkg["scope"]})
        return True, f"Activated signed policy v{pkg['version']}"

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            "SELECT policy_uuid, version, organization, scope, approved_by, content_digest, status, reason, created_at FROM signed_policy_history ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in rows]
