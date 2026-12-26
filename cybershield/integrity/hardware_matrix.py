"""Hardware Integrity Matrix & 3-axis Hardware Trust Assessment (Risk, Confidence, Coverage)."""

from __future__ import annotations

from typing import Any, Optional

from cybershield.core.constants import RiskSeverity
from cybershield.core.time_utils import utc_now_iso

MATRIX_COMPONENTS: tuple[tuple[str, str], ...] = (
    ("Motherboard", "motherboard"),
    ("Processor (CPU)", "processor"),
    ("RAM Modules", "ram"),
    ("Storage (SSD/HDD)", "storage"),
    ("PCI / PCIe Devices", "pci_device"),
    ("Network Interfaces", "network_controller"),
    ("USB Topology", "usb"),
    ("Bluetooth Adapters", "bluetooth"),
    ("BIOS / UEFI Firmware", "bios_uefi"),
    ("Secure Boot State", "secure_boot"),
    ("TPM Evidence", "tpm"),
    ("Chassis Intrusion", "chassis_intrusion"),
)


def _select_group(items: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    if key == "usb":
        return [d for d in items if d.get("bus_type") == "USB" or str(d.get("hardware_class", "")).startswith("usb_")]
    if key == "bluetooth":
        return [d for d in items if d.get("bus_type") == "Bluetooth" or "bluetooth" in str(d.get("hardware_class", ""))]
    return [d for d in items if d.get("hardware_class") == key]


def _signature_tuple(items: list[dict[str, Any]]) -> list[str]:
    return sorted(
        f"{d.get('name')}|{d.get('serial_number') or d.get('instance_id') or ''}|{d.get('firmware_version') or ''}|{d.get('metadata_json') or ''}"
        for d in items
    )


def build_hardware_integrity_matrix(
    approved_items: list[dict[str, Any]],
    current_items: list[dict[str, Any]],
    previous_items: Optional[list[dict[str, Any]]] = None,
    maintenance_uuids: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Build component-by-component Hardware Integrity Matrix distinguishing REPLACED/MODIFIED/UNAVAILABLE."""
    prev = previous_items or []
    maint = maintenance_uuids or set()
    now = utc_now_iso()
    rows: list[dict[str, Any]] = []

    for label, key in MATRIX_COMPONENTS:
        a_grp = _select_group(approved_items, key)
        c_grp = _select_group(current_items, key)
        p_grp = _select_group(prev, key)

        a_summary = f"{len(a_grp)} item(s)" if a_grp else "None / No baseline"
        c_summary = f"{len(c_grp)} item(s)" if c_grp else "Unavailable"
        p_summary = f"{len(p_grp)} item(s)" if p_grp else "N/A"

        if not c_grp and not a_grp:
            diff_type, ver_status, conf, rec = (
                "UNAVAILABLE",
                "UNVERIFIED",
                0.0,
                "Evidence unavailable from current OS interfaces; verify permissions or inspect physically.",
            )
        elif not a_grp and c_grp:
            diff_type, ver_status, conf, rec = (
                "UNVERIFIED",
                "NO_BASELINE",
                0.55,
                "No approved reference baseline exists for this component. Review and approve baseline.",
            )
        elif a_grp and not c_grp:
            diff_type, ver_status, conf, rec = (
                "REMOVED",
                "MISMATCH",
                0.85,
                "Previously approved component is no longer observable; verify maintenance or check hardware.",
            )
        else:
            # Check maintenance override first
            c_uuids = {str(d.get("device_uuid")) for d in c_grp if d.get("device_uuid")}
            a_uuids = {str(d.get("device_uuid")) for d in a_grp if d.get("device_uuid")}
            if _signature_tuple(a_grp) == _signature_tuple(c_grp):
                diff_type, ver_status, conf, rec = "UNCHANGED", "MATCHED", 0.9, "No action required."
            elif c_uuids.issubset(a_uuids | maint) and (c_uuids - a_uuids):
                diff_type, ver_status, conf, rec = "EXPECTED_MAINTENANCE", "MAINTENANCE", 0.85, "Approved maintenance change — approve updated baseline after completion."
            elif len(a_grp) == len(c_grp) and not (a_uuids & c_uuids):
                diff_type, ver_status, conf, rec = "REPLACED", "MISMATCH", 0.9, "Component identity replaced vs approved baseline — verify maintenance ticket or inspect physically."
            elif len(c_grp) > len(a_grp):
                diff_type, ver_status, conf, rec = "ADDED", "MISMATCH", 0.85, "Additional hardware component appeared — verify authorization."
            elif len(c_grp) < len(a_grp):
                diff_type, ver_status, conf, rec = "REMOVED", "MISMATCH", 0.85, "Approved component missing — verify physical presence."
            else:
                diff_type, ver_status, conf, rec = "MODIFIED", "MISMATCH", 0.8, "Component attributes or state changed compared to baseline."

        rows.append({
            "component": label,
            "key": key,
            "approved_reference": a_summary,
            "current_observation": c_summary,
            "previous_observation": p_summary,
            "difference_type": diff_type,
            "evidence_confidence": conf,
            "verification_status": ver_status,
            "last_verification": now,
            "recommended_response": rec,
        })
    return rows


def compute_asset_trust_assessment(
    asset_name: str,
    *,
    parameters: list[dict[str, Any]],
    risk_score: int,
    pending_inspection: bool = False,
) -> dict[str, Any]:
    """Compute the 3 independent measurements: Risk Score, Evidence Confidence, Verification Coverage."""
    total = len(parameters) or 1
    verified_or_checked = sum(1 for p in parameters if p.get("status") not in ("Unavailable", "Unverified"))
    coverage = round(verified_or_checked / total, 2)
    confs = [float(p.get("confidence", 0.0)) for p in parameters if p.get("status") not in ("Unavailable",)]
    avg_conf = round(sum(confs) / len(confs), 2) if confs else 0.0
    severity = RiskSeverity.from_score(risk_score).value
    modified = [p["parameter"] for p in parameters if p.get("status") == "Modified"]

    if modified:
        rec = f"Investigate changed parameter(s): {', '.join(modified)}."
    elif coverage < 0.6:
        rec = "Verification coverage is incomplete — never assume unverified parameters are secure."
    elif pending_inspection:
        rec = "Complete pending physical inspection and verify tamper-evident seal."
    else:
        rec = "All observable parameters matched approved references (re-verify periodically)."

    return {
        "asset_name": asset_name,
        "risk_score": max(0, min(100, int(risk_score))),
        "risk_severity": severity,
        "evidence_confidence": avg_conf,
        "verification_coverage": coverage,
        "coverage_percent": int(round(coverage * 100)),
        "parameters": parameters,
        "recommended_action": rec,
    }
