"""Two-stage hardware event pipeline: Stage A immediate registration + Stage B async enrichment."""

from __future__ import annotations

import json
import logging
import queue
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from cybershield.core.constants import Certainty, RiskSeverity
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.models.schemas import ObservationEvent
from cybershield.security.crypto import canonical_json, hmac_sha256

logger = logging.getLogger("cybershield.two_stage")

_IFACE_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", re.IGNORECASE)
_IFACE_GUID_RE = re.compile(r"\{[0-9A-Fa-f-]{36}\}")


def parse_preliminary_path(device_path: Optional[str]) -> dict[str, Optional[str]]:
    """Extract VID, PID, serial hint, and interface GUID directly from OS device path (0ms, no WMI)."""
    if not device_path:
        return {"vendor_id": None, "product_id": None, "serial_hint": None, "interface_guid": None}
    vid = pid = serial_hint = guid = None
    m = _IFACE_VID_PID_RE.search(device_path)
    if m:
        vid, pid = m.group(1).upper(), m.group(2).upper()
    gm = _IFACE_GUID_RE.search(device_path)
    if gm:
        guid = gm.group(0).upper()
    # Windows device interface format: \\?\USB#VID_xxxx&PID_yyyy#SERIAL#{GUID}
    parts = device_path.replace("\\", "#").split("#")
    if len(parts) >= 4:
        cand = parts[-2].strip()
        if cand and not cand.startswith("{") and not cand.upper().startswith("VID_") and "&" not in cand:
            serial_hint = cand
    return {"vendor_id": vid, "product_id": pid, "serial_hint": serial_hint, "interface_guid": guid}


def _percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return round(ordered[idx], 3)


@dataclass
class _EnrichmentTask:
    event_uuid: str
    notification: RawDeviceNotification
    preliminary: dict[str, Optional[str]]
    queued_at_mono: float
    attempts: int = 0


class TwoStageEventPipeline:
    """Stage A persists & evaluates immediately (<50ms callback); Stage B enriches the same event row."""

    def __init__(
        self,
        db: Database,
        endpoint_id: str,
        *,
        rule_engine: Optional[RuleEngine] = None,
        enricher: Optional[Callable[[RawDeviceNotification, dict[str, Optional[str]]], Optional[dict[str, Any]]]] = None,
        on_enriched: Optional[Callable[[str, RawDeviceNotification, dict[str, Any]], None]] = None,
        notify_callback: Optional[Callable[[dict[str, Any]], None]] = None,
        max_queue: int = 2048,
        max_retries: int = 2,
    ) -> None:
        self.db = db
        self.endpoint_id = endpoint_id
        self.rules = rule_engine
        self._enricher = enricher
        self._on_enriched = on_enriched
        self._notify = notify_callback
        self._max_retries = max(0, int(max_retries))
        self._queue: queue.Queue[Optional[_EnrichmentTask]] = queue.Queue(maxsize=max(16, max_queue))
        self._worker: Optional[threading.Thread] = None
        self._running = False
        self._lock = threading.Lock()
        self._removed_paths: set[str] = set()

        # Real measured latencies (ms)
        self.callback_ms: list[float] = []
        self.persist_ms: list[float] = []
        self.alert_ms: list[float] = []
        self.enrich_ms: list[float] = []
        self.overflow_count = 0
        self.partial_removed_count = 0
        self.failed_persist_count = 0
        self.enriched_count = 0
        self._ensure_enrichment_table()

    def _ensure_enrichment_table(self) -> None:
        """Append-only enrichment log so Stage A security_events rows stay immutable (preserves HMAC chain)."""
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS event_enrichments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                enrichment_uuid TEXT NOT NULL UNIQUE,
                event_uuid TEXT NOT NULL REFERENCES security_events(event_uuid) ON DELETE CASCADE,
                stage TEXT NOT NULL,
                status TEXT NOT NULL,
                enriched_asset_name TEXT,
                details_json TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                prev_hash TEXT,
                record_hash TEXT
            );
            """
        )
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_enrich_event ON event_enrichments(event_uuid, id ASC);")

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker = threading.Thread(target=self._enrichment_loop, daemon=True, name="stage-b-enricher")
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

    def handle_notification(self, notif: RawDeviceNotification) -> dict[str, Any]:
        """Stage A: Immediate durable registration, preliminary rule check, and non-blocking enqueue."""
        t_start = time.perf_counter()
        event_uuid = str(uuid.uuid4())
        prelim = parse_preliminary_path(notif.instance_id or notif.device_name)

        if notif.action == "removal" and notif.instance_id:
            with self._lock:
                self._removed_paths.add(notif.instance_id.upper())
        elif notif.action == "arrival" and notif.instance_id:
            with self._lock:
                self._removed_paths.discard(notif.instance_id.upper())

        ev_type = {
            "arrival": "DEVICE_CONNECTED",
            "removal": "DEVICE_DISCONNECTED",
            "change": "DEVICE_CHANGED",
            "bind": "DEVICE_CONNECTED",
            "unbind": "DEVICE_DISCONNECTED",
            "collector_error": "MONITORING_GAP",
        }.get(notif.action, "DEVICE_OBSERVED")

        details: dict[str, Any] = {
            "stage": "A_preliminary",
            "enrichment_status": "pending" if notif.action in ("arrival", "change", "bind") else "not_required",
            "bus_type": notif.bus_type or ("USB" if prelim["vendor_id"] else None),
            "vendor_id": prelim["vendor_id"],
            "product_id": prelim["product_id"],
            "serial_hint": prelim["serial_hint"],
            "interface_guid": prelim["interface_guid"],
            "device_path": notif.instance_id,
            "approval_status": "unreviewed",
        }
        if notif.details:
            details.update(notif.details)

        asset_name = notif.device_name or (
            f"USB Device {prelim['vendor_id']}:{prelim['product_id']}" if prelim["vendor_id"] else (notif.instance_id or "hardware-event")
        )
        summary = f"Stage A ({notif.action}): {asset_name}"

        t_db = time.perf_counter()
        persisted = False
        try:
            self.db.append_event(
                event_uuid=event_uuid,
                event_type=ev_type,
                endpoint_id=self.endpoint_id,
                asset_name=asset_name,
                timestamp=notif.timestamp or utc_now_iso(),
                certainty=Certainty.VERIFIED_FACT.value,
                source=notif.source,
                severity=RiskSeverity.INFORMATIONAL.value,
                summary=summary,
                details=details,
            )
            persisted = True
        except Exception as exc:
            self.failed_persist_count += 1
            logger.exception("Stage A persistence failed for %s: %s", event_uuid, exc)
        self.persist_ms.append((time.perf_counter() - t_db) * 1000.0)

        # Immediate qualifying rule check + preliminary alert
        fired_alerts = 0
        if persisted and self.rules is not None and notif.action in ("arrival", "change", "collector_error"):
            t_al = time.perf_counter()
            ev_obj = ObservationEvent(
                event_uuid=event_uuid,
                event_type=ev_type,
                endpoint_id=self.endpoint_id,
                asset_name=asset_name,
                timestamp=notif.timestamp or utc_now_iso(),
                certainty=Certainty.OBSERVED_CHANGE.value,
                source=notif.source,
                summary=summary,
                details=details,
            )
            alerts = self.rules.evaluate_event(ev_obj, create_alerts=True)
            fired_alerts = len(alerts)
            if alerts and self._notify:
                try:
                    self._notify(alerts[0].to_dict())
                except Exception:
                    pass
            self.alert_ms.append((time.perf_counter() - t_al) * 1000.0)

        # Enqueue Stage B async enrichment (non-blocking)
        queued = False
        if persisted and self._enricher is not None and notif.action in ("arrival", "change", "bind"):
            try:
                self._queue.put_nowait(_EnrichmentTask(event_uuid=event_uuid, notification=notif, preliminary=prelim, queued_at_mono=time.perf_counter()))
                queued = True
            except queue.Full:
                self.overflow_count += 1
                self.db.append_event(
                    event_uuid=str(uuid.uuid4()),
                    event_type="MONITORING_GAP",
                    endpoint_id=self.endpoint_id,
                    summary=f"Stage B enrichment queue overflow (dropped={self.overflow_count})",
                    severity="Medium",
                    certainty=Certainty.UNAVAILABLE.value,
                    source="two_stage_pipeline",
                    details={"reason": "queue_overflow"},
                )

        elapsed_cb = (time.perf_counter() - t_start) * 1000.0
        self.callback_ms.append(elapsed_cb)
        return {
            "event_uuid": event_uuid,
            "persisted": persisted,
            "queued_for_enrichment": queued,
            "alerts_fired": fired_alerts,
            "callback_ms": round(elapsed_cb, 3),
        }

    def metrics(self) -> dict[str, Any]:
        return {
            "callback_ms": {"p50": _percentile(self.callback_ms, 0.5), "p95": _percentile(self.callback_ms, 0.95), "max": round(max(self.callback_ms, default=0.0), 3)},
            "persist_ms": {"p50": _percentile(self.persist_ms, 0.5), "p95": _percentile(self.persist_ms, 0.95), "max": round(max(self.persist_ms, default=0.0), 3)},
            "alert_ms": {"p50": _percentile(self.alert_ms, 0.5), "p95": _percentile(self.alert_ms, 0.95), "max": round(max(self.alert_ms, default=0.0), 3)},
            "enrich_ms": {"p50": _percentile(self.enrich_ms, 0.5), "p95": _percentile(self.enrich_ms, 0.95), "max": round(max(self.enrich_ms, default=0.0), 3)},
            "queue_depth": self._queue.qsize(),
            "overflow_count": self.overflow_count,
            "partial_removed_count": self.partial_removed_count,
            "failed_persist_count": self.failed_persist_count,
            "enriched_count": self.enriched_count,
        }

    def _enrichment_loop(self) -> None:
        try:
            while self._running or not self._queue.empty():
                try:
                    task = self._queue.get(timeout=0.4)
                except queue.Empty:
                    continue
                if task is None:
                    self._queue.task_done()
                    break
                self._process_enrichment(task)
                self._queue.task_done()
        finally:
            closer = getattr(self.db, "close_thread_connection", None)
            if callable(closer):
                closer()

    def _process_enrichment(self, task: _EnrichmentTask) -> None:
        t0 = time.perf_counter()
        inst = (task.notification.instance_id or "").upper()
        with self._lock:
            was_removed = bool(inst and inst in self._removed_paths)
        if was_removed:
            self.partial_removed_count += 1
            self._update_event_details(task.event_uuid, {"stage": "B_partial_removed", "enrichment_status": "partial_removed"})
            return

        extra: Optional[dict[str, Any]] = None
        try:
            extra = self._enricher(task.notification, task.preliminary) if self._enricher else None
        except Exception as exc:
            if task.attempts < self._max_retries:
                task.attempts += 1
                try:
                    self._queue.put_nowait(task)
                    return
                except queue.Full:
                    pass
            self._update_event_details(task.event_uuid, {"stage": "B_failed", "enrichment_status": "failed", "enrichment_error": str(exc)})
            return

        patch: dict[str, Any] = {"stage": "B_enriched", "enrichment_status": "complete" if extra else "unavailable"}
        if extra:
            patch.update(extra)
        self._update_event_details(task.event_uuid, patch, new_asset_name=extra.get("name") if extra else None)
        self.enriched_count += 1
        self.enrich_ms.append((time.perf_counter() - t0) * 1000.0)
        if extra and self._on_enriched is not None:
            try:
                self._on_enriched(task.event_uuid, task.notification, extra)
            except Exception as exc:
                logger.warning("Stage B on_enriched hook failed for %s: %s", task.event_uuid, exc)

    def _update_event_details(self, event_uuid: str, patch: dict[str, Any], new_asset_name: Optional[str] = None) -> None:
        """Append an immutable HMAC-chained enrichment record instead of mutating security_events.

        Keeping Stage A rows immutable ensures db.verify_event_chain() stays 100% valid forever.
        """
        exists = self.db.fetch_one("SELECT 1 FROM security_events WHERE event_uuid = ?", (event_uuid,))
        if not exists:
            return
        enr_uuid = str(uuid.uuid4())
        ts = utc_now_iso()
        stage = str(patch.get("stage") or "B_enriched")
        status = str(patch.get("enrichment_status") or "complete")
        hmac_key = getattr(self.db, "_hmac_key", None)
        with self.db._write_lock:
            prev_row = self.db.fetch_one("SELECT record_hash FROM event_enrichments ORDER BY id DESC LIMIT 1")
            prev_hash = prev_row["record_hash"] if prev_row and prev_row["record_hash"] else ("0" * 64)
            record_hash = None
            if hmac_key is not None:
                payload = {
                    "enrichment_uuid": enr_uuid,
                    "event_uuid": event_uuid,
                    "stage": stage,
                    "status": status,
                    "enriched_asset_name": new_asset_name or "",
                    "details": patch,
                    "recorded_at": ts,
                }
                record_hash = hmac_sha256(hmac_key, prev_hash.encode("ascii") + b"|" + canonical_json(payload))
            self.db.execute(
                """
                INSERT INTO event_enrichments
                    (enrichment_uuid, event_uuid, stage, status, enriched_asset_name, details_json, recorded_at, prev_hash, record_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    enr_uuid, event_uuid, stage, status, new_asset_name,
                    json.dumps(patch, sort_keys=True), ts,
                    prev_hash if record_hash else None, record_hash,
                ),
            )

    def get_enriched_event(self, event_uuid: str) -> Optional[dict[str, Any]]:
        """Return original immutable Stage A event merged with its latest verified Stage B enrichment."""
        base = self.db.fetch_one("SELECT * FROM security_events WHERE event_uuid = ?", (event_uuid,))
        if not base:
            return None
        enrichments = [
            dict(r)
            for r in self.db.fetch_all("SELECT * FROM event_enrichments WHERE event_uuid = ? ORDER BY id ASC", (event_uuid,))
        ]
        merged_details = json.loads(base["details_json"] or "{}")
        asset_name = base["asset_name"]
        for enr in enrichments:
            merged_details.update(json.loads(enr["details_json"] or "{}"))
            if enr.get("enriched_asset_name"):
                asset_name = enr["enriched_asset_name"]
        return {
            "event_uuid": base["event_uuid"],
            "event_type": base["event_type"],
            "original_asset_name": base["asset_name"],
            "asset_name": asset_name,
            "details": merged_details,
            "enrichment_count": len(enrichments),
            "enrichments": enrichments,
        }

    def verify_enrichment_chain(self) -> tuple[bool, int, Optional[str]]:
        """Verify HMAC-SHA256 hash chain across all append-only event_enrichments records."""
        hmac_key = getattr(self.db, "_hmac_key", None)
        if hmac_key is None:
            return False, 0, "HMAC key unavailable"
        rows = self.db.fetch_all("SELECT * FROM event_enrichments WHERE record_hash IS NOT NULL ORDER BY id ASC")
        prev_hash = "0" * 64
        for row in rows:
            if row["prev_hash"] != prev_hash:
                return False, len(rows), f"Chain break at enrichment_uuid={row['enrichment_uuid']}"
            payload = {
                "enrichment_uuid": row["enrichment_uuid"],
                "event_uuid": row["event_uuid"],
                "stage": row["stage"],
                "status": row["status"],
                "enriched_asset_name": row["enriched_asset_name"] or "",
                "details": json.loads(row["details_json"] or "{}"),
                "recorded_at": row["recorded_at"],
            }
            expected = hmac_sha256(hmac_key, prev_hash.encode("ascii") + b"|" + canonical_json(payload))
            if row["record_hash"] != expected:
                return False, len(rows), f"Hash mismatch at enrichment_uuid={row['enrichment_uuid']}"
            prev_hash = row["record_hash"]
        return True, len(rows), None
