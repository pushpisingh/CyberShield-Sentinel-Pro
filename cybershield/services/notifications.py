"""Desktop notification manager with cooldown, duplicate grouping, quiet hours, and DB history."""

from __future__ import annotations

import logging
import platform
import subprocess
import uuid
from datetime import datetime
from typing import Any, Callable, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database

logger = logging.getLogger("cybershield.notifications")


class NotificationManager:
    def __init__(
        self,
        db: Database,
        *,
        enabled: bool = True,
        cooldown_sec: int = 60,
        quiet_hours: Optional[tuple[int, int]] = None,  # (start_hour, end_hour) local time
        tray_callback: Optional[Callable[[str, str, str], None]] = None,
    ) -> None:
        self.db = db
        self.enabled = enabled
        self.cooldown_sec = max(0, int(cooldown_sec))
        self.quiet_hours = quiet_hours
        self._tray_callback = tray_callback
        self._recent: dict[str, datetime] = {}

    def _in_quiet_hours(self) -> bool:
        if not self.quiet_hours:
            return False
        start_h, end_h = self.quiet_hours
        cur_h = datetime.now().hour
        if start_h <= end_h:
            return start_h <= cur_h < end_h
        return cur_h >= start_h or cur_h < end_h

    def notify(
        self,
        title: str,
        body: str,
        *,
        severity: str = "Medium",
        alert_uuid: Optional[str] = None,
        endpoint_id: str = "local",
        dedup_key: Optional[str] = None,
        send_os_toast: bool = True,
    ) -> Optional[str]:
        """Persist notification to history and optionally emit a native desktop toast respecting cooldowns."""
        key = dedup_key or f"{title}:{endpoint_id}:{severity}"
        now_dt = datetime.now()
        last = self._recent.get(key)
        if last and (now_dt - last).total_seconds() < self.cooldown_sec:
            return None
        self._recent[key] = now_dt

        notif_uuid = str(uuid.uuid4())
        channel = "in_app"
        if self.enabled and send_os_toast and not self._in_quiet_hours():
            if self._tray_callback:
                try:
                    self._tray_callback(title, body, severity)
                    channel = "tray"
                except Exception:
                    pass
            elif platform.system() == "Linux":
                try:
                    subprocess.run(["notify-send", title, body], timeout=3, check=False)
                    channel = "linux_notify_send"
                except OSError:
                    pass

        self.db.execute(
            """
            INSERT INTO notification_history
                (notif_uuid, alert_uuid, severity, title, body, endpoint_id, channel, acknowledged, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (notif_uuid, alert_uuid, severity, title, body, endpoint_id, channel, utc_now_iso()),
        )
        return notif_uuid

    def list_notifications(self, limit: int = 100) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM notification_history ORDER BY id DESC LIMIT ?", (limit,))]

    def acknowledge(self, notif_uuid: str) -> None:
        self.db.execute("UPDATE notification_history SET acknowledged = 1 WHERE notif_uuid = ?", (notif_uuid,))
