"""Windows Event Log reader for PnP and System events (read-only, optional pywin32)."""

from __future__ import annotations

from typing import Any

from cybershield.core.time_utils import utc_now_iso


def read_recent_system_events(max_events: int = 50) -> tuple[list[dict[str, Any]], str | None]:
    """Read recent Windows System events via pywin32 if available and authorized."""
    try:
        import win32evtlog  # type: ignore
    except ImportError:
        return [], "pywin32 not installed"

    events: list[dict[str, Any]] = []
    handle = None
    try:
        handle = win32evtlog.OpenEventLog(None, "System")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        raw_events = win32evtlog.ReadEventLog(handle, flags, 0)
        for ev in (raw_events or [])[:max_events]:
            events.append({
                "event_id": ev.EventID & 0xFFFF,
                "source": str(ev.SourceName),
                "time_generated": ev.TimeGenerated.isoformat() if hasattr(ev.TimeGenerated, "isoformat") else utc_now_iso(),
                "event_type": int(ev.EventType),
            })
        return events, None
    except Exception as exc:
        return [], f"Event Log read unavailable: {exc}"
    finally:
        if handle is not None:
            try:
                win32evtlog.CloseEventLog(handle)
            except Exception:
                pass
