"""Compare current hardware inventory against a trusted baseline, or two baselines."""

from __future__ import annotations

from typing import Any

from cybershield.core.constants import DiffCategory, RiskSeverity

_TRACKED_FIELDS = ("name", "manufacturer", "model", "serial_number", "firmware_version", "hardware_revision", "mac_address", "hardware_class")


def compare_hardware_to_baseline(
    baseline_items: list[dict[str, Any]],
    current_items: list[dict[str, Any]],
    maintenance_uuids: set[str] | None = None,
) -> dict[str, Any]:
    """Classify differences as Added, Removed, Modified, Unchanged, Unavailable, or Expected Maintenance."""
    maint = maintenance_uuids or set()
    base_map = {str(d.get("device_uuid")): d for d in baseline_items if d.get("device_uuid")}
    curr_map = {str(d.get("device_uuid")): d for d in current_items if d.get("device_uuid")}

    differences: list[dict[str, Any]] = []
    counts = {c.value: 0 for c in DiffCategory}

    for dev_uuid, curr in curr_map.items():
        if dev_uuid not in base_map:
            cat = DiffCategory.EXPECTED_MAINTENANCE.value if dev_uuid in maint else DiffCategory.ADDED.value
            sev = RiskSeverity.LOW.value if cat == DiffCategory.EXPECTED_MAINTENANCE.value else (
                RiskSeverity.HIGH.value if curr.get("hardware_class") in ("usb_keyboard", "usb_network", "motherboard", "ram", "storage", "pci_device")
                else RiskSeverity.MEDIUM.value
            )
            counts[cat] += 1
            differences.append({
                "device_uuid": dev_uuid,
                "name": curr.get("name"),
                "hardware_class": curr.get("hardware_class"),
                "category": cat,
                "field": "device_presence",
                "baseline_value": None,
                "current_value": curr.get("name"),
                "severity": sev,
            })
        else:
            base = base_map[dev_uuid]
            changed_any = False
            for field in _TRACKED_FIELDS:
                bv = base.get(field)
                cv = curr.get(field)
                if bv != cv:
                    changed_any = True
                    cat = (
                        DiffCategory.EXPECTED_MAINTENANCE.value
                        if dev_uuid in maint
                        else DiffCategory.MODIFIED.value
                    )
                    counts[cat] += 1
                    differences.append({
                        "device_uuid": dev_uuid,
                        "name": curr.get("name") or base.get("name"),
                        "hardware_class": curr.get("hardware_class"),
                        "category": cat,
                        "field": field,
                        "baseline_value": bv,
                        "current_value": cv,
                        "severity": RiskSeverity.HIGH.value if field in ("serial_number", "firmware_version") else RiskSeverity.MEDIUM.value,
                    })
            if not changed_any:
                counts[DiffCategory.UNCHANGED.value] += 1

    for dev_uuid, base in base_map.items():
        if dev_uuid not in curr_map:
            cat = DiffCategory.EXPECTED_MAINTENANCE.value if dev_uuid in maint else DiffCategory.REMOVED.value
            counts[cat] += 1
            differences.append({
                "device_uuid": dev_uuid,
                "name": base.get("name"),
                "hardware_class": base.get("hardware_class"),
                "category": cat,
                "field": "device_presence",
                "baseline_value": base.get("name"),
                "current_value": None,
                "severity": RiskSeverity.MEDIUM.value,
            })

    return {
        "counts": counts,
        "differences": differences,
        "has_unapproved_changes": any(
            d["category"] in (DiffCategory.ADDED.value, DiffCategory.REMOVED.value, DiffCategory.MODIFIED.value)
            for d in differences
        ),
    }


def compare_two_baselines(base_a: dict[str, Any], base_b: dict[str, Any]) -> dict[str, Any]:
    return compare_hardware_to_baseline(
        base_a.get("hardware_inventory", []),
        base_b.get("hardware_inventory", []),
    )
