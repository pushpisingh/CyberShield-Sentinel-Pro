"""Secret redaction enforced before persistence, display, and report export."""

from __future__ import annotations

import re
from typing import Any

from cybershield.core.constants import REDACTED

# Keys whose values must always be redacted regardless of content
SENSITIVE_KEY_PATTERNS = re.compile(
    r"(pass(word|phrase|wd)?|secret|psk|wpa[_-]?key|wifi[_-]?key|pre[_-]?shared|"
    r"private[_-]?key|api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"bearer|credential|community[_-]?string|snmp[_-]?(auth|priv)|shadow|hash|"
    r"client[_-]?secret|session[_-]?key|encryption[_-]?key|preshared|key_pass)",
    re.IGNORECASE,
)

# Line-level patterns for plain-text router/switch configurations
TEXT_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?im)^(\s*(?:enable\s+)?(?:password|secret|wpa(?:-psk)?|psk|pre-shared-key|community|auth-key|priv-key)\s+(?:\d+\s+)?)(\S.*)$"),
    re.compile(r"(?im)(Authorization:\s*(?:Bearer|Basic)\s+)(\S+)"),
    re.compile(r"(?im)(password|passwd|secret|psk|api[_-]?key|token)(\s*[:=]\s*)([\"']?)([^\"'\s,;]+)\3"),
    re.compile(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?im)(snmp-server\s+community\s+)(\S+)"),
    re.compile(r"(?im)(username\s+\S+\s+(?:privilege\s+\d+\s+)?(?:secret|password)\s+(?:\d+\s+)?)(\S+)"),
    # JSON quoted key-value pairs with optional prefix (e.g. "wifi_password": "...")
    re.compile(
        r'(?im)("[^"]*(?:pass(?:word|phrase|wd)?|secret|psk|wpa[_-]?key|wifi[_-]?key|private[_-]?key|'
        r'api[_-]?key|auth[_-]?token|access[_-]?token|community[_-]?string|credential)[^"]*"\s*:\s*")([^"]*)(")'
    ),
    # XML tag secrets (e.g. <password>...</password>)
    re.compile(
        r'(?is)(<(?:\w+:)?(?:\w*(?:pass(?:word|phrase|wd)?|secret|psk|wpa[_-]?key|api[_-]?key|token|community)\w*)>)(.*?)(</(?:\w+:)?(?:\w*(?:pass(?:word|phrase|wd)?|secret|psk|wpa[_-]?key|api[_-]?key|token|community)\w*)>)'
    ),
]


def redact_text(text: str) -> str:
    """Redact passwords, private keys, tokens, PSKs, and SNMP secrets from raw text."""
    if not text:
        return text
    result = text
    # PEM private keys first (multiline)
    result = TEXT_SECRET_PATTERNS[3].sub(REDACTED, result)
    # JSON quoted sensitive keys
    result = TEXT_SECRET_PATTERNS[6].sub(rf"\1{REDACTED}\3", result)
    # XML sensitive tags
    result = TEXT_SECRET_PATTERNS[7].sub(rf"\1{REDACTED}\3", result)
    # key: value / key=value
    result = TEXT_SECRET_PATTERNS[2].sub(rf"\1\2\3{REDACTED}\3", result)
    # Authorization headers
    result = TEXT_SECRET_PATTERNS[1].sub(rf"\1{REDACTED}", result)
    # Router CLI lines
    result = TEXT_SECRET_PATTERNS[5].sub(rf"\1{REDACTED}", result)
    result = TEXT_SECRET_PATTERNS[4].sub(rf"\1{REDACTED}", result)
    result = TEXT_SECRET_PATTERNS[0].sub(rf"\1{REDACTED}", result)
    return result


def redact_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and secret-bearing string values."""
    if isinstance(data, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in data.items():
            key_str = str(k)
            if SENSITIVE_KEY_PATTERNS.search(key_str):
                cleaned[k] = REDACTED
            else:
                cleaned[k] = redact_dict(v)
        return cleaned
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item) for item in data)
    if isinstance(data, str):
        if "PRIVATE KEY-----" in data or "Authorization:" in data:
            return redact_text(data)
        return data
    return data


def redact_identifier(value: str | None, keep_tail: int = 4) -> str:
    """Optionally mask serial numbers/MACs in exported reports."""
    if not value:
        return "Unavailable"
    if len(value) <= keep_tail:
        return "*" * len(value)
    return ("*" * max(4, len(value) - keep_tail)) + value[-keep_tail:]
