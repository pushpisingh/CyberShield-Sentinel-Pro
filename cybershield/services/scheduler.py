"""Offline integrity verification scheduler preventing overlapping scans and tracking run history."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database


@dataclass
class ScheduledTask:
    task_id: str
    interval_sec: float
    callback: Callable[[], str]
    last_run_mono: float = 0.0
    running: bool = False
    paused: bool = False
    retries: int = 0


class IntegrityScheduler:
    """Resource-aware local scheduler with overlap prevention and SQLite execution history."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._tasks: dict[str, ScheduledTask] = {}
        self._lock = threading.Lock()
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS scheduled_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_uuid TEXT NOT NULL UNIQUE,
                task_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                result TEXT,
                failure_reason TEXT,
                retry_count INTEGER DEFAULT 0
            );
            """
        )

    def register(self, task_id: str, interval_sec: float, callback: Callable[[], str]) -> None:
        with self._lock:
            self._tasks[task_id] = ScheduledTask(task_id=task_id, interval_sec=max(1.0, interval_sec), callback=callback)

    def set_paused(self, task_id: str, paused: bool) -> None:
        with self._lock:
            if task_id in self._tasks:
                self._tasks[task_id].paused = paused

    def run_due(self, now_mono: Optional[float] = None) -> list[dict]:
        """Run all due non-paused, non-overlapping tasks synchronously and record results."""
        cur = now_mono if now_mono is not None else time.monotonic()
        due: list[ScheduledTask] = []
        with self._lock:
            for t in self._tasks.values():
                if t.paused or t.running:
                    continue
                if t.last_run_mono == 0.0 or (cur - t.last_run_mono) >= t.interval_sec:
                    t.running = True
                    due.append(t)

        outcomes: list[dict] = []
        for task in due:
            run_uuid = str(uuid.uuid4())
            started = utc_now_iso()
            result_txt, fail_txt = None, None
            try:
                result_txt = task.callback()
                task.retries = 0
            except Exception as exc:
                fail_txt = str(exc)
                task.retries += 1
            finally:
                with self._lock:
                    task.running = False
                    task.last_run_mono = time.monotonic()
            completed = utc_now_iso()
            self.db.execute(
                "INSERT INTO scheduled_runs (run_uuid, task_id, started_at, completed_at, result, failure_reason, retry_count) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_uuid, task.task_id, started, completed, result_txt, fail_txt, task.retries),
            )
            outcomes.append({"task_id": task.task_id, "ok": fail_txt is None, "result": result_txt, "error": fail_txt})
        return outcomes

    def history(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM scheduled_runs ORDER BY id DESC LIMIT ?", (limit,))]
