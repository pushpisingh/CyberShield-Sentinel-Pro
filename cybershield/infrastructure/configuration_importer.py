"""Offline configuration importer supporting JSON, XML, plain-text CLI, and CSV with secret redaction."""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from cybershield.security.secrets import SENSITIVE_KEY_PATTERNS, redact_dict, redact_text

# Reject binary/proprietary encrypted backups honestly rather than guessing
_BINARY_MAGIC_PREFIXES = (b"\x1f\x8b", b"PK\x03\x04", b"\x00\x00\x00", b"Salted__")


def _xml_to_dict(elem: ET.Element) -> Any:
    children = list(elem)
    if not children:
        return (elem.text or "").strip()
    out: dict[str, Any] = {}
    for ch in children:
        val = _xml_to_dict(ch)
        if ch.tag in out:
            if not isinstance(out[ch.tag], list):
                out[ch.tag] = [out[ch.tag]]
            out[ch.tag].append(val)
        else:
            out[ch.tag] = val
    return out


def _parse_plain_text_config(text: str) -> dict[str, Any]:
    """Parse common router/switch plain-text configuration lines into a structured dict."""
    parsed: dict[str, Any] = {
        "dns_servers": [],
        "admin_accounts": [],
        "ssids": [],
        "port_forwarding": [],
        "firewall_rules": [],
        "vlans": [],
        "settings": {},
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        low = line.lower()
        if low.startswith(("name-server", "dns-server", "dns server", "ip name-server")):
            parsed["dns_servers"].append(line)
        elif low.startswith(("username ", "user ", "admin_account")):
            # Keep username only, strip secret/password fields
            parts = line.split()
            name = parts[1] if len(parts) > 1 else line
            parsed["admin_accounts"].append(name)
        elif "ssid" in low:
            parsed["ssids"].append(line)
        elif any(k in low for k in ("port-forward", "port_forward", "nat rule", "ip nat inside source static")):
            parsed["port_forwarding"].append(line)
        elif any(k in low for k in ("firewall", "access-list", "filter rule")):
            parsed["firewall_rules"].append(line)
        elif low.startswith("vlan "):
            parsed["vlans"].append(line)
        elif "=" in line:
            k, v = line.split("=", 1)
            parsed["settings"][k.strip()] = v.strip()
        elif ":" in line and len(line.split(":", 1)[0].split()) <= 3:
            k, v = line.split(":", 1)
            parsed["settings"][k.strip()] = v.strip()
    # Drop empty lists cleanly
    return {k: v for k, v in parsed.items() if v}


def parse_configuration_text(raw_text: str, fmt: str = "auto") -> tuple[dict[str, Any], str, str]:
    """Parse & redact configuration text. Returns (redacted_dict, redacted_raw, detected_format)."""
    safe_raw = redact_text(raw_text)
    stripped = safe_raw.strip()
    if not stripped:
        raise ValueError("Configuration content is empty.")

    detected = fmt.lower()
    if detected == "auto":
        if stripped.startswith("{") or stripped.startswith("["):
            detected = "json"
        elif stripped.startswith("<"):
            detected = "xml"
        elif "\n" in stripped and "," in stripped.splitlines()[0] and "=" not in stripped.splitlines()[0]:
            detected = "csv"
        else:
            detected = "text"

    if detected == "json":
        obj = json.loads(stripped)
        if not isinstance(obj, dict):
            obj = {"items": obj}
        return redact_dict(obj), safe_raw, "json"

    if detected == "xml":
        if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)\b", stripped):
            raise ValueError("Unsafe XML declaration (DOCTYPE/ENTITY) rejected for security.")
        root = ET.fromstring(stripped)
        return redact_dict({root.tag: _xml_to_dict(root)}), safe_raw, "xml"

    if detected == "csv":
        reader = csv.DictReader(io.StringIO(stripped))
        rows = []
        for r in reader:
            row_dict = redact_dict(dict(r))
            # Also redact key-value style CSV rows (e.g. param=password, value=secret)
            key_col = next((row_dict.get(c) for c in ("param", "parameter", "key", "setting", "name", "field") if c in row_dict), None)
            if key_col and SENSITIVE_KEY_PATTERNS.search(str(key_col)):
                for val_col in ("value", "current_value", "approved_value", "val"):
                    if val_col in row_dict:
                        row_dict[val_col] = "[REDACTED]"
            rows.append(row_dict)
        return {"rows": rows}, safe_raw, "csv"

    return redact_dict(_parse_plain_text_config(safe_raw)), safe_raw, "text"


def import_configuration_file(file_path: Path, fmt: str = "auto") -> tuple[dict[str, Any], str, str]:
    """Read and parse an offline router/switch/AP config file while rejecting unsupported binary backups."""
    raw_bytes = file_path.read_bytes()
    for prefix in _BINARY_MAGIC_PREFIXES:
        if raw_bytes.startswith(prefix):
            raise ValueError(
                "Unsupported proprietary/encrypted binary configuration backup. "
                "Export an authorized plain-text, JSON, XML, or CSV configuration."
            )
    if b"\x00" in raw_bytes[:512]:
        raise ValueError("Binary file detected — configuration verification unavailable without authorized vendor export.")
    text = raw_bytes.decode("utf-8", errors="replace")
    return parse_configuration_text(text, fmt=fmt)
