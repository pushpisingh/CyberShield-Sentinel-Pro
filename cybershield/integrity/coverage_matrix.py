"""4-axis Security Coverage Matrix: Risk, Evidence Confidence, Verification Coverage, Monitoring Availability."""

from __future__ import annotations

from typing import Any

REQUIRED_COVERAGE_DOMAINS: tuple[str, ...] = (
    "hardware_inventory",
    "native_hardware_events",
    "usb_monitoring",
    "bluetooth_monitoring",
    "storage_monitoring",
    "network_inventory",
    "router_configuration",
    "hardware_baseline",
    "firmware_version",
    "firmware_measurement",
    "hardware_backed_evidence",
    "secure_boot",
    "tpm",
    "physical_inspection",
    "background_service",
    "central_synchronization",
)


def compute_coverage_matrix(
    domain_statuses: dict[str, str],
    *,
    risk_score: int = 0,
    evidence_confidence: float = 0.0,
) -> dict[str, Any]:
    """Compute honest 4-axis posture — never yields 100% when required evidence is missing."""
    rows: list[dict[str, str]] = []
    verified_or_observed = 0
    monitored = 0
    gaps: list[str] = []

    for dom in REQUIRED_COVERAGE_DOMAINS:
        st = domain_statuses.get(dom, "Never tested")
        if st in ("Verified", "Observed"):
            verified_or_observed += 1
        if st in ("Verified", "Observed", "Partially monitored"):
            monitored += 1
        else:
            gaps.append(f"{dom}:{st}")
        rows.append({"domain": dom, "status": st})

    total = len(REQUIRED_COVERAGE_DOMAINS)
    ver_cov = round(verified_or_observed / total, 2)
    mon_avail = round(monitored / total, 2)
    return {
        "security_risk": max(0, min(100, int(risk_score))),
        "evidence_confidence": round(max(0.0, min(1.0, evidence_confidence)), 2),
        "verification_coverage": ver_cov,
        "monitoring_availability": mon_avail,
        "domains": rows,
        "gaps": gaps,
        "can_claim_fully_verified": len(gaps) == 0,
    }
