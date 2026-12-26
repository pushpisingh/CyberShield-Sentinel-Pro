"""Explainable 0-100 Risk Assessment Engine separated strictly from evidence confidence."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.core.constants import RiskSeverity
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.models.schemas import RiskAssessmentResult


class RiskEngine:
    """Computes deduplicated, explainable risk scores (0–100) separate from confidence."""

    def __init__(self, db: Optional[Database] = None) -> None:
        self.db = db

    def assess(
        self,
        findings: list[dict[str, Any]],
        *,
        asset_id: Optional[str] = None,
        persist: bool = True,
    ) -> RiskAssessmentResult:
        """Group repeated findings by rule_id so repeated observations never inflate risk."""
        deduped: dict[str, dict[str, Any]] = {}
        for f in findings:
            rid = str(f.get("rule_id") or f.get("name") or "UNKNOWN")
            weight = max(0, min(100, int(f.get("risk_weight", 0))))
            conf = max(0.0, min(1.0, float(f.get("confidence", 0.5))))
            prev = deduped.get(rid)
            if prev is None or weight > prev["weight"]:
                deduped[rid] = {
                    "rule_id": rid,
                    "label": f.get("title") or f.get("label") or rid,
                    "weight": weight,
                    "confidence": conf,
                }

        if not deduped:
            return RiskAssessmentResult(
                score=0,
                severity=RiskSeverity.INFORMATIONAL.value,
                confidence=0.0,
                requires_verification=False,
                breakdown=[],
                rationale="No risk-contributing findings observed (does not guarantee absence of unobservable tampering).",
            )

        # Highest single risk + diminishing contribution (0.25x) from additional distinct rules, capped at 100
        ordered = sorted(deduped.values(), key=lambda x: x["weight"], reverse=True)
        total = ordered[0]["weight"] + sum(int(round(item["weight"] * 0.25)) for item in ordered[1:])
        score = max(0, min(100, total))
        avg_conf = round(sum(item["confidence"] for item in ordered) / len(ordered), 2)
        severity = RiskSeverity.from_score(score).value
        requires_verification = score >= 60 and avg_conf < 0.65

        rationale = (
            f"Base max finding {ordered[0]['rule_id']} ({ordered[0]['weight']}) + "
            f"{len(ordered) - 1} distinct secondary rule(s) at 25% weight. "
            f"Average evidence confidence: {avg_conf:.2f}."
        )
        if requires_verification:
            rationale += " HIGH RISK WITH WEAK EVIDENCE — requires independent verification."

        result = RiskAssessmentResult(
            score=score,
            severity=severity,
            confidence=avg_conf,
            requires_verification=requires_verification,
            breakdown=ordered,
            rationale=rationale,
        )

        if persist and self.db is not None:
            self.db.execute(
                """
                INSERT INTO risk_assessments (
                    assessment_uuid, asset_id, score, severity, confidence,
                    requires_verification, breakdown_json, rationale, assessed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()), asset_id, result.score, result.severity,
                    result.confidence, 1 if result.requires_verification else 0,
                    json.dumps(result.breakdown), result.rationale, utc_now_iso(),
                ),
            )
        return result
