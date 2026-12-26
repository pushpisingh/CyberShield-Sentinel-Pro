"""UTC timestamp utilities with configurable local timezone display."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from zoneinfo import ZoneInfo


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return utc_now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def to_iso(dt: Optional[datetime]) -> Optional[str]:
    """Convert a datetime to canonical UTC ISO-8601 string."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 string into a UTC timezone-aware datetime."""
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_local(value: Optional[str | datetime], tz_name: str = "local", fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    """Format a UTC timestamp for display in the user's selected timezone."""
    dt = parse_iso(value) if isinstance(value, str) else value
    if dt is None:
        return "Unavailable"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if tz_name == "local":
        target = dt.astimezone()
    elif tz_name.upper() == "UTC":
        target = dt.astimezone(timezone.utc)
    else:
        try:
            target = dt.astimezone(ZoneInfo(tz_name))
        except Exception:
            target = dt.astimezone()
    return target.strftime(fmt)


def seconds_between(start_iso: Optional[str], end_iso: Optional[str]) -> Optional[float]:
    """Compute elapsed seconds between two ISO timestamps."""
    start = parse_iso(start_iso)
    end = parse_iso(end_iso)
    if start is None or end is None:
        return None
    return max(0.0, (end - start).total_seconds())
