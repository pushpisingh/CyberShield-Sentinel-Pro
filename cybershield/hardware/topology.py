"""Parent-child hardware topology builder for Device Relationship Map."""

from __future__ import annotations

from typing import Any


def build_topology_tree(devices: list[dict[str, Any]], endpoint_name: str = "Local Endpoint") -> dict[str, Any]:
    """Group hardware devices into a tree structure rooted at the endpoint."""
    root: dict[str, Any] = {
        "name": endpoint_name,
        "category": "endpoint",
        "children": [],
    }
    by_category: dict[str, list[dict[str, Any]]] = {}
    for d in devices:
        cat = d.get("hardware_class") or "unknown"
        by_category.setdefault(cat, []).append(d)

    for cat in sorted(by_category):
        group_node = {
            "name": cat.replace("_", " ").title(),
            "category": cat,
            "count": len(by_category[cat]),
            "children": [
                {
                    "device_uuid": item.get("device_uuid"),
                    "name": item.get("name"),
                    "category": item.get("hardware_class"),
                    "bus_type": item.get("bus_type"),
                    "approval_status": item.get("approval_status"),
                    "integrity_status": item.get("integrity_status"),
                    "connected": bool(item.get("connected", 1)),
                }
                for item in by_category[cat]
            ],
        }
        root["children"].append(group_node)
    return root
