"""Bounded hardware event dispatcher with state-aware deduplication, overflow detection, and targeted callbacks."""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.hardware.event_origin import EventOrigin, classify_event_origin

logger = logging.getLogger("cybershield.dispatcher")

_NEVER_DEDUP_ACTIONS = frozenset({"suspend", "resume", "collector_error"})
_PHYSICAL_STATES = frozenset({"arrival", "removal", "bind", "unbind"})


def _normalize_device_key(notif: "RawDeviceNotification") -> str:
    """Build a physical-instance key without merging distinct serial-less devices by VID:PID alone."""
    inst = (notif.instance_id or "").strip().upper()
    if inst:
        return f"INST:{inst}"
    name = (notif.device_name or "").strip().upper()
    bus = (notif.bus_type or "").strip().upper()
    port = str(notif.details.get("physical_port") or notif.details.get("port") or "").strip().upper()
    return f"FALLBACK:{bus}:{port}:{name}"


@dataclass
class RawDeviceNotification:
    action: str  # arrival | removal | change | bind | unbind | suspend | resume | collector_error
    instance_id: Optional[str] = None
    device_name: Optional[str] = None
    bus_type: Optional[str] = None
    source: str = "unknown"
    origin: Optional[str] = None
    timestamp: str = field(default_factory=utc_now_iso)
    details: dict = field(default_factory=dict)
    # Opaque one-time receipt issued ONLY by MonitoringAgent's registered listener callback.
    # Arbitrary caller-supplied values are NEVER trusted without matching internal agent state.
    receipt_id: Optional[str] = None

    def resolved_origin(self) -> EventOrigin:
        return classify_event_origin(self.source, self.origin)


class HardwareEventDispatcher:
    """Thread-safe bounded dispatcher with state-aware deduplication (preserves rapid reconnects)."""

    def __init__(
        self,
        maxsize: int = 2048,
        dedup_window_sec: float = 0.75,
        on_event: Optional[Callable[[RawDeviceNotification], None]] = None,
        on_overflow: Optional[Callable[[int], None]] = None,
    ) -> None:
        self._queue: queue.Queue[Optional[RawDeviceNotification]] = queue.Queue(maxsize=max(16, maxsize))
        self._dedup_window = max(0.0, dedup_window_sec)
        # device_key -> (last_action, monotonic_ts)
        self._device_state: dict[str, tuple[str, float]] = {}
        self._dedup_lock = threading.Lock()
        self._on_event = on_event
        self._on_overflow = on_overflow
        self._worker: Optional[threading.Thread] = None
        self._running = False
        self.dropped_count = 0
        self.processed_count = 0
        self.deduplicated_count = 0
        self.accepted_count = 0

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker = threading.Thread(target=self._run, daemon=True, name="hw-event-dispatcher")
        self._worker.start()

    def stop(self, timeout: float = 3.0) -> None:
        if not self._running:
            return
        self._running = False
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._worker:
            self._worker.join(timeout=timeout)
            self._worker = None

    def submit(self, notif: RawDeviceNotification) -> bool:
        """Enqueue notification without blocking hardware listener thread.

        Alternating physical state transitions (arrival -> removal -> arrival -> removal)
        are ALWAYS preserved. Only repeated identical states within `dedup_window_sec`
        on the same physical device key are suppressed as duplicate OS callbacks.
        """
        action = (notif.action or "").strip().lower()
        dev_key = _normalize_device_key(notif)
        now_m = time.monotonic()

        with self._dedup_lock:
            prev = self._device_state.get(dev_key)
            if action not in _NEVER_DEDUP_ACTIONS:
                if prev is not None:
                    prev_action, prev_t = prev
                    # Suppress ONLY repeated identical state within window (e.g. arrival -> arrival)
                    if action == prev_action and (now_m - prev_t) < self._dedup_window:
                        self.deduplicated_count += 1
                        return False
                # Record latest transition state (even if non-physical `change`, avoid clobbering physical? Track directly.)
                if action in _PHYSICAL_STATES or prev is None:
                    self._device_state[dev_key] = (action, now_m)
                else:
                    # `change` updates only if same action repeats rapidly; keep physical state intact
                    self._device_state[f"{dev_key}#CHANGE"] = (action, now_m)

            if len(self._device_state) > 4096:
                cutoff = now_m - max(5.0, self._dedup_window * 8)
                self._device_state = {k: v for k, v in self._device_state.items() if v[1] >= cutoff}

        try:
            self._queue.put_nowait(notif)
            self.accepted_count += 1
            return True
        except queue.Full:
            self.dropped_count += 1
            logger.warning("Hardware event queue overflow (dropped=%d)", self.dropped_count)
            if self._on_overflow:
                try:
                    self._on_overflow(self.dropped_count)
                except Exception:
                    pass
            return False

    @property
    def depth(self) -> int:
        return self._queue.qsize()

    def _run(self) -> None:
        while self._running or not self._queue.empty():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._queue.task_done()
                break
            try:
                if self._on_event:
                    self._on_event(item)
                self.processed_count += 1
            except Exception as exc:
                logger.exception("Error processing hardware event %s: %s", item.action, exc)
            finally:
                self._queue.task_done()
