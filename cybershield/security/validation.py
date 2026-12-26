"""Input, identifier, IP, and filesystem path validation helpers."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_.\-:]+")


def sanitize_identifier(value: str, max_len: int = 128) -> str:
    """Clean an identifier for safe logging/display."""
    cleaned = _SAFE_ID_RE.sub("_", value.strip())
    return cleaned[:max_len]


def validate_safe_path(path: str | Path, allowed_base: Path | None = None, must_exist: bool = False) -> Path:
    """Resolve and validate a local path against traversal outside an optional root."""
    p = Path(path).expanduser().resolve()
    if allowed_base is not None:
        base = allowed_base.resolve()
        try:
            p.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"Path '{p}' escapes allowed directory '{base}'") from exc
    if must_exist and not p.exists():
        raise FileNotFoundError(f"File does not exist: {p}")
    return p


def validate_ip_or_empty(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def validate_mac(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", value)
    if len(cleaned) != 12:
        return None
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))
