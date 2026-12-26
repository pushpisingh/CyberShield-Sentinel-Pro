"""Vendor-neutral configuration normalizer stripping volatile dynamic fields."""

from __future__ import annotations

import re
from typing import Any

from cybershield.security.secrets import redact_dict

# Volatile operational fields that change routinely and should not trigger false alerts
DYNAMIC_KEY_RE = re.compile(
    r"^(uptime|timestamp|last[_-]?seen|exported[_-]?at|generated[_-]?at|"
    r"rx[_-]?(bytes|packets)|tx[_-]?(bytes|packets)|counters?|byte[_-]?count|"
    r"packet[_-]?count|clock|current[_-]?time|cpu[_-]?load|free[_-]?memory|"
    r"temperature|lease[_-]?remaining|session[_-]?count)$",
    re.IGNORECASE,
)


def normalize_configuration(config: dict[str, Any]) -> dict[str, Any]:
    """Redact secrets, strip dynamic counters/uptime, and preserve meaningful list order."""
    redacted = redact_dict(config)
    return _strip_dynamic(redacted)


def _strip_dynamic(node: Any) -> Any:
    if isinstance(node, dict):
        cleaned: dict[str, Any] = {}
        for k in sorted(node.keys(), key=lambda x: str(x)):
            if DYNAMIC_KEY_RE.match(str(k).strip()):
                continue
            cleaned[str(k)] = _strip_dynamic(node[k])
        return cleaned
    if isinstance(node, list):
        # Preserve ordering intentionally because firewall/ACL/route order affects meaning
        return [_strip_dynamic(item) for item in node]
    return node
