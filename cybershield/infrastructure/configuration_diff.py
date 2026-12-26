"""Ordered, security-aware configuration difference engine for routers/switches/APs."""

from __future__ import annotations

from typing import Any

from cybershield.core.constants import DiffCategory, RiskSeverity
from cybershield.core.time_utils import utc_now_iso
from cybershield.infrastructure.configuration_normalizer import normalize_configuration
from cybershield.models.schemas import ConfigDiffItem

_CRITICAL_KEYWORDS = ("admin_account", "remote_admin", "firewall", "firmware", "identity", "serial")
_HIGH_KEYWORDS = ("dns", "forward", "nat", "wireless_security", "logging", "syslog", "vlan", "gateway", "route")
_MEDIUM_KEYWORDS = ("ssid", "guest", "upnp", "dhcp", "vpn", "ntp", "wps", "lan", "wan")


def _classify_severity(param: str) -> tuple[str, str]:
    low = param.lower()
    if any(k in low for k in _CRITICAL_KEYWORDS):
        return RiskSeverity.HIGH.value, "Verify authorized change ticket and inspect administrator audit logs immediately."
    if any(k in low for k in _HIGH_KEYWORDS):
        return RiskSeverity.HIGH.value, "Audit affected network/security policy against the approved golden baseline."
    if any(k in low for k in _MEDIUM_KEYWORDS):
        return RiskSeverity.MEDIUM.value, "Review configuration difference with the network administrator."
    return RiskSeverity.LOW.value, "Confirm whether this configuration update was intentional."


def _flatten(node: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)) and v:
                if isinstance(v, dict):
                    out.update(_flatten(v, key))
                else:
                    # Keep list as ordered JSON-like value so order changes are flagged
                    out[key] = v
            else:
                out[key] = v
    else:
        out[prefix or "root"] = node
    return out


def diff_configurations(
    approved_config: dict[str, Any],
    current_config: dict[str, Any],
    *,
    evidence_source: str = "offline_import",
    config_scope: str = "running",
) -> list[ConfigDiffItem]:
    """Compare normalized approved vs current configurations and return ConfigDiffItem entries."""
    norm_approved = normalize_configuration(approved_config)
    norm_current = normalize_configuration(current_config)
    flat_a = _flatten(norm_approved)
    flat_c = _flatten(norm_current)
    now = utc_now_iso()
    diffs: list[ConfigDiffItem] = []

    all_keys = sorted(set(flat_a.keys()) | set(flat_c.keys()))
    for key in all_keys:
        in_a = key in flat_a
        in_c = key in flat_c
        va = flat_a.get(key)
        vc = flat_c.get(key)
        if in_a and not in_c:
            sev, action = _classify_severity(key)
            diffs.append(ConfigDiffItem(
                parameter=key, approved_value=va, current_value=None,
                category=DiffCategory.REMOVED.value, severity=sev,
                evidence_source=evidence_source, observed_at=now,
                recommended_action=action, config_scope=config_scope,
            ))
        elif in_c and not in_a:
            sev, action = _classify_severity(key)
            diffs.append(ConfigDiffItem(
                parameter=key, approved_value=None, current_value=vc,
                category=DiffCategory.ADDED.value, severity=sev,
                evidence_source=evidence_source, observed_at=now,
                recommended_action=action, config_scope=config_scope,
            ))
        elif va != vc:
            sev, action = _classify_severity(key)
            diffs.append(ConfigDiffItem(
                parameter=key, approved_value=va, current_value=vc,
                category=DiffCategory.MODIFIED.value, severity=sev,
                evidence_source=evidence_source, observed_at=now,
                recommended_action=action, config_scope=config_scope,
            ))
    return diffs
