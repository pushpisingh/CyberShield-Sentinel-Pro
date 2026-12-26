"""Managed router, switch, and access point registry & baseline configuration comparison."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Optional

from cybershield.core.constants import Certainty, EventType, RiskSeverity
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.infrastructure.adapters import get_adapter
from cybershield.infrastructure.configuration_diff import diff_configurations
from cybershield.infrastructure.configuration_importer import import_configuration_file, parse_configuration_text
from cybershield.infrastructure.configuration_normalizer import normalize_configuration
from cybershield.models.schemas import ConfigDiffItem
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import canonical_json, compute_sha256


class InfrastructureManager:
    """Manages authorized routers, switches, APs, golden configs, snapshots, and diffs."""

    def __init__(self, db: Database, audit: Optional[AuditLogger] = None) -> None:
        self.db = db
        self.audit = audit

    def register_asset(
        self,
        name: str,
        *,
        asset_type: str = "router",
        manufacturer: Optional[str] = None,
        model: Optional[str] = None,
        serial_number: Optional[str] = None,
        hardware_revision: Optional[str] = None,
        firmware_version: Optional[str] = None,
        management_ip: Optional[str] = None,
        location: Optional[str] = None,
        asset_tag: Optional[str] = None,
        monitoring_source: str = "offline_import",
    ) -> str:
        infra_uuid = str(uuid.uuid4())
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO managed_infrastructure (
                infra_uuid, name, asset_type, manufacturer, model, serial_number,
                hardware_revision, firmware_version, management_ip, location, asset_tag,
                monitoring_source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                infra_uuid, name, asset_type, manufacturer, model, serial_number,
                hardware_revision, firmware_version, management_ip, location, asset_tag,
                monitoring_source, now,
            ),
        )
        if self.audit:
            self.audit.record("local-admin", "infrastructure_registered", asset_type, infra_uuid, {"name": name})
        return infra_uuid

    def import_config(
        self,
        infra_uuid: str,
        file_path: Optional[Path] = None,
        raw_text: Optional[str] = None,
        *,
        config_scope: str = "running",
        set_as_baseline: bool = False,
        approved_by: Optional[str] = None,
        source: str = "offline_import",
        notes: str = "",
    ) -> dict[str, Any]:
        """Import a configuration snapshot, redact secrets, normalize, store, and diff against baseline."""
        if file_path is not None:
            parsed, safe_raw, fmt = import_configuration_file(file_path)
        elif raw_text is not None:
            parsed, safe_raw, fmt = parse_configuration_text(raw_text)
        else:
            raise ValueError("Provide either file_path or raw_text")

        adapter = get_adapter(raw_text=safe_raw)
        if adapter.metadata.adapter_id != "generic":
            try:
                vendor_parsed = adapter.parse(safe_raw)
                if vendor_parsed:
                    parsed = vendor_parsed
                    fmt = adapter.metadata.adapter_id
            except Exception:
                pass

        normalized = normalize_configuration(parsed)
        digest = compute_sha256(canonical_json(normalized))
        now = utc_now_iso()
        config_uuid = str(uuid.uuid4())
        snap_uuid = str(uuid.uuid4())

        prev_ver = self.db.fetch_scalar(
            "SELECT MAX(version) FROM infrastructure_configurations WHERE infra_uuid = ? AND config_scope = ?",
            (infra_uuid, config_scope),
            default=0,
        )
        next_ver = int(prev_ver or 0) + 1

        if set_as_baseline and not approved_by:
            raise ValueError("Explicit approving administrator is required to approve a golden configuration.")

        with self.db.transaction() as conn:
            if set_as_baseline:
                conn.execute(
                    "UPDATE infrastructure_configurations SET is_baseline = 0 WHERE infra_uuid = ? AND config_scope = ?",
                    (infra_uuid, config_scope),
                )
            conn.execute(
                """
                INSERT INTO infrastructure_configurations (
                    config_uuid, infra_uuid, config_scope, adapter_type, is_baseline, version,
                    normalized_json, raw_redacted, sha256_digest, source, approved_by, collected_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    config_uuid, infra_uuid, config_scope, fmt, 1 if set_as_baseline else 0, next_ver,
                    json.dumps(normalized, sort_keys=True), safe_raw, digest, source, approved_by, now, notes,
                ),
            )
            conn.execute(
                """
                INSERT INTO configuration_snapshots
                    (snapshot_uuid, infra_uuid, config_scope, sha256_digest, normalized_json, source, captured_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (snap_uuid, infra_uuid, config_scope, digest, json.dumps(normalized, sort_keys=True), source, now),
            )

        diffs: list[ConfigDiffItem] = []
        asset = self.db.fetch_one("SELECT * FROM managed_infrastructure WHERE infra_uuid = ?", (infra_uuid,))
        asset_name = asset["name"] if asset else infra_uuid

        if set_as_baseline:
            self.db.execute(
                """
                UPDATE managed_infrastructure SET
                    config_integrity_status = 'verified', last_verified_at = ?,
                    approved_firmware_version = COALESCE(?, approved_firmware_version)
                WHERE infra_uuid = ?
                """,
                (now, str(normalized.get("firmware_version") or "") or None, infra_uuid),
            )
            if self.audit:
                self.audit.record(
                    approved_by or "local-admin", "golden_config_approved", "infrastructure",
                    infra_uuid, {"config_uuid": config_uuid, "version": next_ver, "digest": digest},
                )
        else:
            baseline_row = self.db.fetch_one(
                "SELECT * FROM infrastructure_configurations WHERE infra_uuid = ? AND config_scope = ? AND is_baseline = 1 ORDER BY version DESC LIMIT 1",
                (infra_uuid, config_scope),
            )
            if baseline_row:
                approved_cfg = json.loads(baseline_row["normalized_json"])
                diffs = diff_configurations(approved_cfg, normalized, evidence_source=source, config_scope=config_scope)
                for d in diffs:
                    self.db.execute(
                        """
                        INSERT INTO configuration_differences (
                            diff_uuid, infra_uuid, baseline_config_uuid, current_config_uuid,
                            parameter, approved_value, current_value, change_category, severity,
                            evidence_source, config_scope, observed_at, status, recommended_action
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                        """,
                        (
                            str(uuid.uuid4()), infra_uuid, baseline_row["config_uuid"], config_uuid,
                            d.parameter, json.dumps(d.approved_value), json.dumps(d.current_value),
                            d.category, d.severity, d.evidence_source, d.config_scope,
                            d.observed_at, d.recommended_action,
                        ),
                    )
                status = "mismatch" if diffs else "verified"
                self.db.execute(
                    "UPDATE managed_infrastructure SET config_integrity_status = ?, last_verified_at = ?, last_config_change_at = CASE WHEN ? THEN ? ELSE last_config_change_at END WHERE infra_uuid = ?",
                    (status, now, 1 if diffs else 0, now, infra_uuid),
                )
                if diffs:
                    highest = RiskSeverity.HIGH.value if any(x.severity in ("High", "Critical") for x in diffs) else RiskSeverity.MEDIUM.value
                    self.db.append_event(
                        event_uuid=str(uuid.uuid4()),
                        event_type=EventType.ROUTER_CONFIGURATION_CHANGED.value,
                        endpoint_id="local",
                        device_uuid=infra_uuid,
                        asset_name=asset_name,
                        summary=f"Configuration mismatch on {asset_name}: {len(diffs)} parameter(s) changed",
                        severity=highest,
                        certainty=Certainty.OBSERVED_CHANGE.value,
                        source=source,
                        details={
                            "diff_exists": True,
                            "config_scope": config_scope,
                            "parameters": [x.parameter for x in diffs],
                        },
                    )
                    # Create actionable alert for the highest-impact change
                    self.db.execute(
                        """
                        INSERT INTO security_alerts (
                            alert_uuid, rule_id, title, asset_id, asset_name, endpoint_id,
                            description, changed_parameter, previous_value, current_value,
                            evidence_source, certainty, severity, risk_score, confidence, status,
                            recommended_action, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, 0.9, 'open', ?, ?, ?)
                        """,
                        (
                            str(uuid.uuid4()),
                            self._rule_for_diffs(diffs),
                            f"Unexpected configuration change on {asset_name}",
                            infra_uuid, asset_name,
                            f"{len(diffs)} parameter(s) differ from approved golden configuration ({config_scope}).",
                            ", ".join(x.parameter for x in diffs[:5]),
                            json.dumps({x.parameter: x.approved_value for x in diffs[:3]}),
                            json.dumps({x.parameter: x.current_value for x in diffs[:3]}),
                            source, Certainty.OBSERVED_CHANGE.value, highest,
                            65 if highest == "High" else 45,
                            diffs[0].recommended_action, now, now,
                        ),
                    )
        return {
            "config_uuid": config_uuid,
            "version": next_ver,
            "digest": digest,
            "format": fmt,
            "diff_count": len(diffs),
            "diffs": [d.to_dict() for d in diffs],
        }

    @staticmethod
    def _rule_for_diffs(diffs: list[ConfigDiffItem]) -> str:
        params = " ".join(d.parameter.lower() for d in diffs)
        if "remote_admin" in params:
            return "RT002"
        if "admin_account" in params:
            return "RT003"
        if "dns" in params:
            return "RT001"
        if "forward" in params or "nat" in params:
            return "RT005"
        if "firewall" in params:
            return "RT006"
        if "logging" in params or "syslog" in params:
            return "RT010"
        if "ssid" in params:
            return "RT009"
        return "RT004"

    def list_assets(self, asset_type: Optional[str] = None) -> list[dict[str, Any]]:
        if asset_type:
            rows = self.db.fetch_all(
                "SELECT * FROM managed_infrastructure WHERE asset_type = ? ORDER BY name", (asset_type,)
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM managed_infrastructure ORDER BY asset_type, name")
        return [dict(r) for r in rows]

    def list_diffs(self, infra_uuid: Optional[str] = None) -> list[dict[str, Any]]:
        if infra_uuid:
            rows = self.db.fetch_all(
                "SELECT * FROM configuration_differences WHERE infra_uuid = ? ORDER BY observed_at DESC",
                (infra_uuid,),
            )
        else:
            rows = self.db.fetch_all("SELECT * FROM configuration_differences ORDER BY observed_at DESC LIMIT 500")
        return [dict(r) for r in rows]
