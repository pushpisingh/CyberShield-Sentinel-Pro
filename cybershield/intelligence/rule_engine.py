"""Declarative JSON offline security rules engine (zero arbitrary Python execution)."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, Optional

from cybershield.core.config import resources_dir
from cybershield.core.constants import Certainty, RiskSeverity
from cybershield.core.time_utils import parse_iso, utc_now, utc_now_iso
from cybershield.database.connection import Database
from cybershield.models.schemas import ObservationEvent, RuleDefinition, SecurityAlert


class RuleEngine:
    """Evaluates normalized ObservationEvents against validated declarative security rules."""

    def __init__(self, db: Database, rules_path: Optional[Path] = None) -> None:
        self.db = db
        self._last_fired: dict[str, str] = {}
        self.seed_default_rules(rules_path)

    def seed_default_rules(self, rules_path: Optional[Path] = None) -> int:
        path = rules_path or (resources_dir() / "default_rules.json")
        if not path.exists():
            return 0
        raw_rules = json.loads(path.read_text(encoding="utf-8"))
        now = utc_now_iso()
        inserted = 0
        for item in raw_rules:
            existing = self.db.fetch_one("SELECT 1 FROM security_rules WHERE rule_id = ?", (item["rule_id"],))
            if existing:
                continue
            self.db.execute(
                """
                INSERT INTO security_rules (
                    rule_id, display_name, description, event_types_json, conditions_json,
                    severity, risk_weight, evidence_requirements, scope, exceptions_json,
                    cooldown_sec, enabled, recommended_response, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["rule_id"], item["display_name"], item["description"],
                    json.dumps(item.get("event_types", [])),
                    json.dumps(item.get("conditions", {})),
                    item.get("severity", "Low"),
                    int(item.get("risk_weight", 10)),
                    item.get("evidence_requirements", ""),
                    item.get("scope", "endpoint"),
                    json.dumps(item.get("exceptions", [])),
                    int(item.get("cooldown_sec", 300)),
                    1 if item.get("enabled", True) else 0,
                    item.get("recommended_response", ""),
                    now,
                ),
            )
            inserted += 1
        return inserted

    def list_rules(self) -> list[RuleDefinition]:
        rows = self.db.fetch_all("SELECT * FROM security_rules ORDER BY rule_id ASC")
        return [self._row_to_rule(r) for r in rows]

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        self.db.execute(
            "UPDATE security_rules SET enabled = ?, updated_at = ? WHERE rule_id = ?",
            (1 if enabled else 0, utc_now_iso(), rule_id),
        )

    def evaluate_event(self, event: ObservationEvent, create_alerts: bool = True) -> list[SecurityAlert]:
        """Match a single event against all enabled rules respecting cooldowns."""
        rules = [r for r in self.list_rules() if r.enabled]
        context = self._build_context(event)
        alerts: list[SecurityAlert] = []
        for rule in rules:
            if rule.event_types and event.event_type not in rule.event_types:
                continue
            if not self._conditions_match(rule.conditions, context):
                continue
            cooldown_key = f"{rule.rule_id}:{event.device_uuid or event.asset_name or event.endpoint_id}"
            if self._in_cooldown(cooldown_key, rule.cooldown_sec):
                continue
            # RC17: Persistent missing-source gaps (SYS002: tpm/secure_boot) keep ONE open alert per source instead of repeating hourly
            if create_alerts and rule.rule_id == "SYS002":
                existing_open = self.db.fetch_one(
                    "SELECT 1 FROM security_alerts WHERE rule_id = 'SYS002' AND endpoint_id = ? AND asset_name = ? AND status = 'open' LIMIT 1",
                    (event.endpoint_id, event.asset_name or event.endpoint_id),
                )
                if existing_open:
                    continue
            self._last_fired[cooldown_key] = utc_now_iso()
            conf = self._confidence_for_certainty(event.certainty)
            alert = SecurityAlert(
                alert_uuid=str(uuid.uuid4()),
                rule_id=rule.rule_id,
                title=rule.display_name,
                asset_id=event.device_uuid,
                asset_name=event.asset_name or event.endpoint_id,
                endpoint_id=event.endpoint_id,
                description=event.summary or rule.description,
                evidence_source=event.source,
                certainty=event.certainty,
                severity=RiskSeverity.from_score(rule.risk_weight).value if rule.risk_weight >= 80 else rule.severity,
                risk_score=rule.risk_weight,
                confidence=conf,
                recommended_action=rule.recommended_response,
                created_at=event.timestamp,
                updated_at=event.timestamp,
            )
            if create_alerts:
                self._persist_alert(alert)
            alerts.append(alert)
        return alerts

    def _build_context(self, event: ObservationEvent) -> dict[str, Any]:
        ctx = dict(event.details or {})
        ctx.setdefault("category", ctx.get("hardware_class"))
        ctx.setdefault("event_type", event.event_type)
        ctx.setdefault("source", event.source)
        if "parameters" in ctx and isinstance(ctx["parameters"], list):
            ctx["parameters_text"] = " ".join(str(p).lower() for p in ctx["parameters"])
        else:
            ctx["parameters_text"] = str(ctx.get("parameter") or "").lower()
        return ctx

    @staticmethod
    def _conditions_match(conditions: dict[str, Any], ctx: dict[str, Any]) -> bool:
        for key, expected in conditions.items():
            if key.endswith("_eq"):
                field = key[:-3]
                if ctx.get(field) != expected:
                    return False
            elif key.endswith("_ne"):
                field = key[:-3]
                if ctx.get(field) == expected:
                    return False
            elif key.endswith("_in"):
                field = key[:-3]
                if ctx.get(field) not in expected:
                    return False
            elif key == "parameter_contains":
                if str(expected).lower() not in ctx.get("parameters_text", ""):
                    return False
            else:
                if ctx.get(key) != expected:
                    return False
        return True

    def _in_cooldown(self, key: str, cooldown_sec: int) -> bool:
        if cooldown_sec <= 0:
            return False
        last = self._last_fired.get(key)
        if not last:
            return False
        dt = parse_iso(last)
        if dt is None:
            return False
        return (utc_now() - dt) < timedelta(seconds=cooldown_sec)

    @staticmethod
    def _confidence_for_certainty(certainty: str) -> float:
        return {
            Certainty.VERIFIED_FACT.value: 0.95,
            Certainty.OBSERVED_CHANGE.value: 0.85,
            Certainty.INFERRED.value: 0.6,
            Certainty.SUSPECTED.value: 0.45,
            Certainty.UNAVAILABLE.value: 0.15,
        }.get(certainty, 0.5)

    def _persist_alert(self, alert: SecurityAlert) -> None:
        self.db.execute(
            """
            INSERT INTO security_alerts (
                alert_uuid, rule_id, title, asset_id, asset_name, endpoint_id,
                description, changed_parameter, previous_value, current_value,
                evidence_source, certainty, severity, risk_score, confidence, status,
                recommended_action, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
            """,
            (
                alert.alert_uuid, alert.rule_id, alert.title, alert.asset_id, alert.asset_name,
                alert.endpoint_id, alert.description, alert.changed_parameter, alert.previous_value,
                alert.current_value, alert.evidence_source, alert.certainty, alert.severity,
                alert.risk_score, alert.confidence, alert.recommended_action,
                alert.created_at, alert.updated_at,
            ),
        )

    @staticmethod
    def _row_to_rule(row: Any) -> RuleDefinition:
        return RuleDefinition(
            rule_id=row["rule_id"],
            display_name=row["display_name"],
            description=row["description"],
            event_types=json.loads(row["event_types_json"] or "[]"),
            conditions=json.loads(row["conditions_json"] or "{}"),
            severity=row["severity"],
            risk_weight=int(row["risk_weight"]),
            evidence_requirements=row["evidence_requirements"] or "",
            scope=row["scope"],
            exceptions=json.loads(row["exceptions_json"] or "[]"),
            cooldown_sec=int(row["cooldown_sec"]),
            enabled=bool(row["enabled"]),
            recommended_response=row["recommended_response"] or "",
        )
