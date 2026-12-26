"""Trusted Hardware Baseline Engine — explicit admin approval, versioning, digest & Ed25519 signing."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.constants import BaselineCategory, EventType, RiskSeverity
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.models.schemas import BaselineRecord
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import canonical_json, compute_sha256, sign_payload, verify_signature
from cybershield.security.secrets import redact_dict


class BaselineManager:
    """Manages immutable, versioned, administrator-approved reference baselines."""

    def __init__(
        self,
        db: Database,
        audit: Optional[AuditLogger] = None,
        signing_private_pem: Optional[bytes] = None,
        signing_public_pem: Optional[bytes] = None,
    ) -> None:
        self.db = db
        self.audit = audit
        self._priv = signing_private_pem
        self._pub = signing_public_pem

    def compute_digest(self, payload: dict[str, Any]) -> str:
        return compute_sha256(canonical_json(payload))

    def create_and_approve_baseline(
        self,
        asset_uuid: str,
        approved_by: str,
        *,
        asset_type: str = "endpoint",
        category: str = BaselineCategory.ORGANIZATION_APPROVED.value,
        hardware_inventory: Optional[list[dict[str, Any]]] = None,
        approved_configuration: Optional[dict[str, Any]] = None,
        firmware_measurements: Optional[list[dict[str, Any]]] = None,
        evidence_source: str = "collector",
        notes: str = "",
    ) -> BaselineRecord:
        """Create a new versioned baseline. Requires explicit approving administrator name."""
        if not approved_by or not approved_by.strip():
            raise ValueError("Explicit approving administrator is required to trust a baseline.")

        if hardware_inventory is None and asset_type == "endpoint":
            rows = self.db.fetch_all(
                "SELECT device_uuid, name, manufacturer, model, vendor_id, product_id, serial_number, "
                "hardware_revision, firmware_version, hardware_class, bus_type, mac_address, parent_device, "
                "capabilities_json, metadata_json FROM hardware_devices WHERE endpoint_id = ? AND connected = 1 "
                "ORDER BY device_uuid",
                (asset_uuid,),
            )
            hardware_inventory = [dict(r) for r in rows]

        hw = hardware_inventory or []
        cfg = redact_dict(approved_configuration or {})
        fw = firmware_measurements or []
        expected_ifaces = sorted({str(d.get("name")) for d in hw if d.get("hardware_class") in ("network_controller", "usb_network")})
        expected_comps = sorted({str(d.get("device_uuid")) for d in hw if d.get("device_uuid")})

        prev_ver = self.db.fetch_scalar(
            "SELECT MAX(version) FROM trusted_baselines WHERE asset_uuid = ?",
            (asset_uuid,),
            default=0,
        )
        next_ver = int(prev_ver or 0) + 1
        now = utc_now_iso()

        canonical_payload = {
            "asset_uuid": asset_uuid,
            "asset_type": asset_type,
            "category": category,
            "version": next_ver,
            "hardware_inventory": hw,
            "approved_configuration": cfg,
            "firmware_measurements": fw,
        }
        digest = self.compute_digest(canonical_payload)
        signature = sign_payload(self._priv, digest) if self._priv else None

        rec = BaselineRecord(
            baseline_uuid=str(uuid.uuid4()),
            asset_uuid=asset_uuid,
            asset_type=asset_type,
            category=category,
            version=next_ver,
            hardware_inventory=hw,
            device_identifiers={"count": len(hw)},
            firmware_measurements=fw,
            approved_configuration=cfg,
            expected_interfaces=expected_ifaces,
            expected_components=expected_comps,
            evidence_source=evidence_source,
            collection_timestamp=now,
            approved_by=approved_by.strip(),
            approval_timestamp=now,
            integrity_digest=digest,
            signature=signature,
            notes=notes,
            is_active=True,
        )

        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE trusted_baselines SET is_active = 0 WHERE asset_uuid = ? AND is_active = 1",
                (asset_uuid,),
            )
            conn.execute(
                """
                INSERT INTO trusted_baselines (
                    baseline_uuid, asset_uuid, asset_type, category, version,
                    hardware_inventory_json, device_identifiers_json, firmware_measurements_json,
                    approved_configuration_json, expected_interfaces_json, expected_components_json,
                    exceptions_json, evidence_source, collection_timestamp, approved_by,
                    approval_timestamp, integrity_digest, signature, notes, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    rec.baseline_uuid, rec.asset_uuid, rec.asset_type, rec.category, rec.version,
                    json.dumps(hw, sort_keys=True), json.dumps(rec.device_identifiers),
                    json.dumps(fw, sort_keys=True), json.dumps(cfg, sort_keys=True),
                    json.dumps(expected_ifaces), json.dumps(expected_comps),
                    json.dumps([]), rec.evidence_source, rec.collection_timestamp,
                    rec.approved_by, rec.approval_timestamp, rec.integrity_digest,
                    rec.signature, rec.notes,
                ),
            )
            conn.execute(
                """
                INSERT INTO baseline_versions
                    (baseline_uuid, asset_uuid, version, category, integrity_digest, signature, action, actor, timestamp, notes)
                VALUES (?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?)
                """,
                (
                    rec.baseline_uuid, rec.asset_uuid, rec.version, rec.category,
                    rec.integrity_digest, rec.signature, rec.approved_by, now, notes,
                ),
            )
            if asset_type == "endpoint":
                conn.execute(
                    "UPDATE hardware_devices SET baseline_version = ?, integrity_status = 'verified' WHERE endpoint_id = ? AND connected = 1",
                    (next_ver, asset_uuid),
                )

        if self.audit:
            self.audit.record(
                actor=approved_by.strip(),
                action="baseline_approved",
                target_type=asset_type,
                target_id=rec.baseline_uuid,
                details={"asset_uuid": asset_uuid, "version": next_ver, "category": category, "digest": digest},
            )
        self.db.append_event(
            event_uuid=str(uuid.uuid4()),
            event_type=EventType.HARDWARE_BASELINE_CHANGED.value,
            endpoint_id=asset_uuid if asset_type == "endpoint" else "local",
            summary=f"Trusted baseline v{next_ver} approved for {asset_uuid} by {approved_by.strip()}",
            severity=RiskSeverity.LOW.value,
            source="baseline_manager",
            details={"baseline_uuid": rec.baseline_uuid, "version": next_ver, "baseline_action": True, "digest": digest},
        )
        return rec

    def get_active_baseline(self, asset_uuid: str) -> Optional[dict[str, Any]]:
        row = self.db.fetch_one(
            "SELECT * FROM trusted_baselines WHERE asset_uuid = ? AND is_active = 1 ORDER BY version DESC LIMIT 1",
            (asset_uuid,),
        )
        return self._decode_row(row) if row else None

    def get_baseline(self, baseline_uuid: str) -> Optional[dict[str, Any]]:
        row = self.db.fetch_one(
            "SELECT * FROM trusted_baselines WHERE baseline_uuid = ?", (baseline_uuid,)
        )
        return self._decode_row(row) if row else None

    def list_baselines(self, asset_uuid: Optional[str] = None) -> list[dict[str, Any]]:
        if asset_uuid:
            rows = self.db.fetch_all(
                "SELECT * FROM trusted_baselines WHERE asset_uuid = ? ORDER BY version DESC", (asset_uuid,)
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM trusted_baselines ORDER BY approval_timestamp DESC")
        return [self._decode_row(r) for r in rows]

    def restore_baseline(self, baseline_uuid: str, actor: str) -> bool:
        target = self.get_baseline(baseline_uuid)
        if not target:
            return False
        now = utc_now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE trusted_baselines SET is_active = 0 WHERE asset_uuid = ?",
                (target["asset_uuid"],),
            )
            conn.execute(
                "UPDATE trusted_baselines SET is_active = 1 WHERE baseline_uuid = ?",
                (baseline_uuid,),
            )
            conn.execute(
                """
                INSERT INTO baseline_versions
                    (baseline_uuid, asset_uuid, version, category, integrity_digest, signature, action, actor, timestamp, notes)
                VALUES (?, ?, ?, ?, ?, ?, 'restored', ?, ?, ?)
                """,
                (
                    baseline_uuid, target["asset_uuid"], target["version"], target["category"],
                    target["integrity_digest"], target.get("signature"), actor, now,
                    f"Restored baseline v{target['version']}",
                ),
            )
        if self.audit:
            self.audit.record(actor, "baseline_restored", target["asset_type"], baseline_uuid, {"version": target["version"]})
        return True

    def verify_baseline_integrity(self, baseline_uuid: str) -> tuple[bool, str]:
        """Verify stored SHA-256 digest and optional Ed25519 signature."""
        rec = self.get_baseline(baseline_uuid)
        if not rec:
            return False, "Baseline not found"
        payload = {
            "asset_uuid": rec["asset_uuid"],
            "asset_type": rec["asset_type"],
            "category": rec["category"],
            "version": rec["version"],
            "hardware_inventory": rec["hardware_inventory"],
            "approved_configuration": rec["approved_configuration"],
            "firmware_measurements": rec["firmware_measurements"],
        }
        expected_digest = self.compute_digest(payload)
        if expected_digest != rec["integrity_digest"]:
            return False, "Integrity digest mismatch — baseline may have been modified outside authorized workflow"
        if rec.get("signature"):
            if not self._pub:
                return False, "Digest matches, but signing public key is unavailable to verify signature"
            if not verify_signature(self._pub, expected_digest, rec["signature"]):
                return False, "Digital signature invalid"
            return True, "Digest and Ed25519 signature verified"
        return True, "SHA-256 integrity digest verified (unsigned)"

    @staticmethod
    def _decode_row(row: Any) -> dict[str, Any]:
        d = dict(row)
        d["hardware_inventory"] = json.loads(d.pop("hardware_inventory_json", "[]") or "[]")
        d["device_identifiers"] = json.loads(d.pop("device_identifiers_json", "{}") or "{}")
        d["firmware_measurements"] = json.loads(d.pop("firmware_measurements_json", "[]") or "[]")
        d["approved_configuration"] = json.loads(d.pop("approved_configuration_json", "{}") or "{}")
        d["expected_interfaces"] = json.loads(d.pop("expected_interfaces_json", "[]") or "[]")
        d["expected_components"] = json.loads(d.pop("expected_components_json", "[]") or "[]")
        d["exceptions"] = json.loads(d.pop("exceptions_json", "[]") or "[]")
        return d
