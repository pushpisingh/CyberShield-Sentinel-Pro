"""Evidence-based physical hardware acceptance testing controller (never fabricates physical results)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.hardware.event_origin import EventOrigin, classify_event_origin, is_physical_native_origin

ACCEPTANCE_CATEGORIES: tuple[str, ...] = (
    "USB flash drive",
    "USB keyboard",
    "USB mouse",
    "USB hub",
    "External HDD",
    "External SSD",
    "USB Ethernet adapter",
    "USB Wi-Fi adapter",
    "Android mobile phone",
    "USB Bluetooth adapter",
    "Webcam",
    "Memory card reader",
    "Composite USB device",
)

VERIFICATION_CHECKLIST: tuple[str, ...] = (
    "Existing device inventory captured",
    "Physical device insertion performed",
    "Native OS notification received",
    "Device identity resolved accurately",
    "Security policy evaluated",
    "Database event persisted",
    "Desktop notification emitted",
    "Hardware Digital Passport updated",
    "Physical disconnection performed",
    "Session duration computed",
    "Historical event retained after restart",
)

_TERMINAL_STATUSES: frozenset[str] = frozenset({
    "PHYSICAL_PASS",
    "SYNTHETIC_PASS",
    "FAILED",
    "NON_PHYSICAL",
    "UNVERIFIED_ORIGIN",
})


@dataclass
class AcceptanceTestRecord:
    category: str
    status: str = "VALIDATION_PENDING"
    cycles_completed: int = 0
    target_cycles: int = 20
    mode: str = "physical"  # physical | synthetic
    test_run_uuid: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: str = field(default_factory=utc_now_iso)
    detection_latency_ms: Optional[float] = None
    metadata_latency_ms: Optional[float] = None
    db_write_latency_ms: Optional[float] = None
    notification_latency_ms: Optional[float] = None
    missed_events: int = 0
    duplicate_events: int = 0
    identity_errors: int = 0
    unrelated_events: int = 0
    notes: str = ""
    recorded_at: str = field(default_factory=utc_now_iso)


class AcceptanceWizardController:
    """Positive-evidence controller enforcing F1-F3, F5-F7, F11-F16, and F18-F23 strictly."""

    def __init__(
        self,
        progress_path: Optional[Path] = None,
        *,
        target_cycles: int = 20,
        endpoint_id: Optional[str] = None,
    ) -> None:
        self.progress_path = Path(progress_path) if progress_path is not None else None
        self.endpoint_id: Optional[str] = endpoint_id
        self.target_cycles = max(1, int(target_cycles))
        self.records: dict[str, AcceptanceTestRecord] = {
            cat: AcceptanceTestRecord(category=cat, target_cycles=self.target_cycles)
            for cat in ACCEPTANCE_CATEGORIES
        }
        self.run_history: list[dict[str, Any]] = []
        self.active_category: Optional[str] = None
        self.active_mode: str = "physical"
        self.paused: bool = False
        self.awaiting_action: str = "idle"  # idle | insert | remove | complete
        self.initial_inventory_count: int = 0
        self.cycle_events: list[dict[str, Any]] = []
        self.rejected_events: list[dict[str, Any]] = []
        self.failed_cycles: int = 0
        self.last_rejection_reason: Optional[str] = None
        self.last_load_error: Optional[str] = None
        # RC11/RC12: Bounded async classification & live diagnostic display state
        self.classification_status: str = "idle"
        self.last_detected_device_name: Optional[str] = None
        self.last_detected_device_path: Optional[str] = None
        self.last_observed_category: Optional[str] = None
        self.last_classification_source: Optional[str] = None
        self.last_classification_confidence: Optional[float] = None
        self.last_connection_status: str = "disconnected"
        self.last_native_notification_at: Optional[str] = None
        self.last_accepted_event: Optional[str] = None
        self.last_rejected_event: Optional[str] = None
        self.pending_enrichment_count: int = 0
        self._pending_classification: Optional[dict[str, Any]] = None
        self._seen_event_uuids: set[str] = set()
        self._completed_session_uuids: set[str] = set()
        self._open_arrival: Optional[dict[str, Any]] = None
        self._current_cycle_uuid: Optional[str] = None
        self._has_synthetic_in_run: bool = False
        self._has_nonphysical_in_run: bool = False
        self._has_unverified_origin_in_run: bool = False
        if self.progress_path and self.progress_path.exists():
            self.load_progress()

    def _is_terminal(self, rec: Optional[AcceptanceTestRecord]) -> bool:
        if rec is None:
            return False
        return self.awaiting_action == "complete" or rec.status in _TERMINAL_STATUSES

    def _reject(self, rec: Optional[AcceptanceTestRecord], reason: str, *, set_incomplete: bool = False, note: str = "") -> dict[str, Any]:
        self.last_rejection_reason = reason
        self.last_rejected_event = f"{utc_now_iso()} | {reason}"
        if rec is not None:
            if set_incomplete and not self._is_terminal(rec):
                if rec.status != "INCOMPLETE":
                    self.failed_cycles += 1
                rec.status = "INCOMPLETE"
            if note:
                rec.notes = note
            self.save_progress()
            return {"accepted": False, "reason": reason, "cycles_completed": rec.cycles_completed, "status": rec.status}
        self.save_progress()
        return {"accepted": False, "reason": reason}

    def operator_instruction(self) -> str:
        """Clear, action-oriented instruction for the operator."""
        rec = self.records.get(self.active_category) if self.active_category else None
        if not rec:
            return "INSERT USB DEVICE"
        if rec.status in ("PHYSICAL_PASS", "SYNTHETIC_PASS"):
            return "ALL CYCLES VERIFIED"
        if rec.status == "PAUSED" or self.paused:
            return "PAUSED"
        if rec.status == "INCOMPLETE":
            return "CYCLE INCOMPLETE — RETRY REQUIRED"
        if self.classification_status == "CLASSIFICATION_PENDING":
            return "VERIFYING DEVICE"
        if self.awaiting_action == "remove":
            return "SAFELY REMOVE DEVICE"
        if self.awaiting_action == "insert":
            return "CYCLE VERIFIED — INSERT USB DEVICE" if rec.cycles_completed > 0 else "INSERT USB DEVICE"
        return "INSERT USB DEVICE"

    def start_session(
        self,
        category: str,
        initial_inventory_count: int,
        *,
        target_cycles: Optional[int] = None,
        mode: str = "physical",
    ) -> AcceptanceTestRecord:
        if category not in self.records:
            raise ValueError(f"Unsupported acceptance category: {category}")
        if mode not in ("physical", "synthetic"):
            raise ValueError(f"Invalid acceptance mode: {mode}")

        prev = self.records[category]
        if prev.cycles_completed > 0 or prev.status not in ("VALIDATION_PENDING",):
            self.run_history.append(asdict(prev))

        new_target = max(1, int(target_cycles)) if target_cycles is not None else self.target_cycles
        fresh = AcceptanceTestRecord(
            category=category,
            status="WAITING_FOR_INSERTION",
            cycles_completed=0,
            target_cycles=new_target,
            mode=mode,
            test_run_uuid=str(uuid.uuid4()),
            started_at=utc_now_iso(),
            recorded_at=utc_now_iso(),
        )
        self.records[category] = fresh
        self.active_category = category
        self.active_mode = mode
        self.paused = False
        self.initial_inventory_count = int(initial_inventory_count)
        self.awaiting_action = "insert"
        self.last_rejection_reason = None
        self.classification_status = "idle"
        self.last_detected_device_name = None
        self.last_detected_device_path = None
        self.last_observed_category = None
        self.last_classification_source = None
        self.last_classification_confidence = None
        self.last_connection_status = "disconnected"
        self.last_accepted_event = None
        self.last_rejected_event = None
        self.failed_cycles = 0
        self.rejected_events = []
        self._pending_classification = None
        self._open_arrival = None
        self._current_cycle_uuid = None
        self._seen_event_uuids = set()
        self._completed_session_uuids = set()
        self._has_synthetic_in_run = (mode == "synthetic")
        self._has_nonphysical_in_run = False
        self._has_unverified_origin_in_run = False
        self.save_progress()
        return fresh

    def resume_unfinished_session(self, category: Optional[str] = None) -> Optional[AcceptanceTestRecord]:
        cat = category or self.active_category
        if not cat or cat not in self.records:
            return None
        rec = self.records[cat]
        # F23: Never overwrite or silently restart a completed/terminal run on resume!
        if self._is_terminal(rec):
            return rec
        if self.awaiting_action == "idle":
            return rec
        self.active_category = cat
        self.paused = False
        rec.status = "WAITING_FOR_REMOVAL" if self._open_arrival else "WAITING_FOR_INSERTION"
        self.awaiting_action = "remove" if self._open_arrival else "insert"
        self.save_progress()
        return rec

    def cancel_active_session(self) -> None:
        if self.active_category:
            rec = self.records[self.active_category]
            if not self._is_terminal(rec):
                rec.status = "INCOMPLETE"
            self.run_history.append(asdict(rec))
        self.active_category = None
        self._open_arrival = None
        self._current_cycle_uuid = None
        self.awaiting_action = "idle"
        self.paused = False
        self.save_progress()

    def restart_failed_cycle(self) -> None:
        if not self.active_category:
            return
        rec = self.records[self.active_category]
        if self._is_terminal(rec):
            return
        # RC12: Preserve failed evidence & completed cycle count; cleanly re-arm next physical insertion.
        if self._open_arrival is not None:
            self.rejected_events.append(dict(self._open_arrival, retry_reason="operator_retry_failed_cycle"))
        if rec.status == "INCOMPLETE" and self.failed_cycles == 0:
            self.failed_cycles += 1
        self._open_arrival = None
        self._pending_classification = None
        self._current_cycle_uuid = None
        self.last_rejection_reason = None
        self.classification_status = "idle"
        self.last_connection_status = "disconnected"
        self.awaiting_action = "insert"
        rec.status = "WAITING_FOR_INSERTION"
        rec.notes = "Previous incomplete cycle retained as evidence; ready for next insertion."
        rec.recorded_at = utc_now_iso()
        self.save_progress()

    def pause(self) -> None:
        if not self.active_category:
            return
        rec = self.records[self.active_category]
        # F23: Terminal results are immutable under pause/resume/duplicate UI actions!
        if self._is_terminal(rec):
            return
        self.paused = True
        rec.status = "PAUSED"
        self.save_progress()

    def resume(self) -> None:
        if not self.active_category:
            return
        rec = self.records[self.active_category]
        if self._is_terminal(rec):
            return
        self.resume_unfinished_session(self.active_category)

    def status_snapshot(self) -> dict[str, Any]:
        rec = self.records.get(self.active_category) if self.active_category else None
        return {
            "endpoint_id": self.endpoint_id,
            "active_category": self.active_category,
            "mode": self.active_mode,
            "paused": self.paused,
            "awaiting_action": self.awaiting_action,
            "current_cycle_uuid": self._current_cycle_uuid,
            "last_rejection_reason": self.last_rejection_reason,
            "last_load_error": self.last_load_error,
            "classification_status": self.classification_status,
            "last_detected_device_name": self.last_detected_device_name,
            "last_detected_device_path": self.last_detected_device_path,
            "last_observed_category": self.last_observed_category,
            "last_classification_source": self.last_classification_source,
            "last_classification_confidence": self.last_classification_confidence,
            "last_connection_status": self.last_connection_status,
            "last_native_notification_at": self.last_native_notification_at,
            "last_accepted_event": self.last_accepted_event,
            "last_rejected_event": self.last_rejected_event,
            "failed_cycles": self.failed_cycles,
            "pending_enrichment_count": self.pending_enrichment_count,
            "has_pending_classification": self._pending_classification is not None,
            "operator_instruction": self.operator_instruction(),
            "automatic_receipt_verified": bool(rec and rec.status == "PHYSICAL_PASS"),
            "operator_confirmed": False,  # Always explicit until a human operator confirms G2
            "record": asdict(rec) if rec else None,
            "history_count": len(self.run_history),
        }

    def defer_pending_arrival(
        self,
        *,
        event_uuid: str,
        source: str,
        origin: Optional[str] = None,
        device_uuid: Optional[str] = None,
        device_key: Optional[str] = None,
        device_name: Optional[str] = None,
        serial_hint: Optional[str] = None,
        session_uuid: Optional[str] = None,
        db_write_ms: Optional[float] = None,
        is_physical: Optional[bool] = None,
        listener_verified: Optional[bool] = None,
        persisted: Optional[bool] = None,
        timestamp: Optional[str] = None,
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        """Hold a registered arrival whose category awaits Stage B / child USBSTOR evidence (RC11)."""
        if not self.active_category or self.paused:
            return {"deferred": False, "reason": "no_active_session_or_paused"}
        rec = self.records[self.active_category]
        if self._is_terminal(rec) or self.awaiting_action != "insert":
            return {"deferred": False, "reason": "not_awaiting_insertion"}
        ev_id = str(event_uuid or "").strip()
        if not ev_id or ev_id in self._seen_event_uuids:
            return {"deferred": False, "reason": "invalid_or_duplicate_event_uuid"}
        self._pending_classification = {
            "event_uuid": ev_id,
            "source": source,
            "origin": origin,
            "device_uuid": device_uuid,
            "device_key": device_key,
            "device_name": device_name,
            "serial_hint": (serial_hint or "").strip().upper() or None,
            "session_uuid": session_uuid,
            "db_write_ms": db_write_ms,
            "is_physical": is_physical,
            "listener_verified": listener_verified,
            "persisted": persisted,
            "timestamp": timestamp or utc_now_iso(),
            "queued_at_mono": time.monotonic(),
            "timeout_sec": max(1.0, float(timeout_sec)),
        }
        self.classification_status = "CLASSIFICATION_PENDING"
        self.last_detected_device_name = device_name or device_key
        self.last_observed_category = None
        self.last_classification_source = "awaiting_enrichment"
        self.last_connection_status = "connected"
        self.last_native_notification_at = timestamp or utc_now_iso()
        rec.status = "CLASSIFICATION_PENDING"
        self.save_progress()
        return {"deferred": True, "classification_status": "CLASSIFICATION_PENDING", "event_uuid": ev_id}

    def has_pending_classification(self) -> Optional[dict[str, Any]]:
        """Return copy of active pending arrival metadata (or None)."""
        if self._pending_classification is None:
            return None
        return dict(self._pending_classification)

    def resolve_pending_arrival(
        self,
        observed_category: Optional[str],
        *,
        device_name: Optional[str] = None,
        classification_source: Optional[str] = None,
        db: Any = None,
    ) -> dict[str, Any]:
        """Promote a deferred arrival once independent evidence resolves its category (preserving original IDs!)."""
        pend = self._pending_classification
        if pend is None:
            return {"resolved": False, "reason": "no_pending_classification"}
        if not observed_category:
            # Check bounded timeout
            if (time.monotonic() - float(pend.get("queued_at_mono") or 0.0)) >= float(pend.get("timeout_sec") or 8.0):
                return self.expire_pending_classification("CLASSIFICATION_TIMEOUT")
            return {"resolved": False, "reason": "still_pending"}
        self._pending_classification = None
        self.classification_status = "CLASSIFICATION_RESOLVED"
        self.last_observed_category = observed_category
        self.last_classification_source = classification_source or "enrichment"
        if device_name:
            self.last_detected_device_name = device_name
        res = self.record_observation(
            "arrival",
            event_uuid=pend["event_uuid"],
            source=pend["source"],
            origin=pend.get("origin"),
            category=observed_category,
            device_uuid=pend.get("device_uuid"),
            device_key=pend.get("device_key"),
            session_uuid=pend.get("session_uuid"),
            db_write_ms=pend.get("db_write_ms"),
            is_physical=pend.get("is_physical"),
            listener_verified=pend.get("listener_verified"),
            persisted=pend.get("persisted"),
            db=db,
        )
        if not res.get("accepted") and self.active_category:
            rec = self.records[self.active_category]
            if not self._is_terminal(rec) and self.awaiting_action == "insert":
                rec.status = "WAITING_FOR_INSERTION"
            self.save_progress()
        return {"resolved": True, "classification_status": "CLASSIFICATION_RESOLVED", "result": res}

    def expire_pending_classification(self, reason: str = "CLASSIFICATION_TIMEOUT") -> dict[str, Any]:
        """Terminate a pending arrival honestly without fabricating category evidence."""
        pend = self._pending_classification
        self._pending_classification = None
        if reason not in ("CLASSIFICATION_TIMEOUT", "CLASSIFICATION_UNAVAILABLE"):
            reason = "CLASSIFICATION_UNAVAILABLE"
        self.classification_status = reason
        self.last_rejection_reason = reason
        self.last_classification_source = "none"
        if self.active_category:
            rec = self.records[self.active_category]
            if not self._is_terminal(rec) and self.awaiting_action == "insert":
                rec.status = "WAITING_FOR_INSERTION"
                rec.notes = f"Pending arrival unresolved: {reason}."
        self.save_progress()
        return {"resolved": False, "classification_status": reason, "reason": reason, "had_pending": pend is not None}

    def _classify_observation(
        self,
        *,
        source: str,
        origin: Optional[str],
        is_physical: Optional[bool],
        listener_verified: Optional[bool],
    ) -> tuple[EventOrigin, bool, str, str]:
        """Return `(resolved_origin, effective_physical, decision, decision_reason)`.

        Requires AFFIRMATIVE positive evidence for physical qualification:
        - origin is WINDOWS_NATIVE or LINUX_NATIVE
        - listener_verified is strictly True (None or omitted NEVER qualifies — F20)
        - is_physical is NOT False (explicit False overrides native source & listener flag — F19)
        - active_mode != 'synthetic'
        """
        resolved_origin = classify_event_origin(source, origin)
        origin_is_native = is_physical_native_origin(source, origin)

        if self.active_mode == "synthetic" or resolved_origin == EventOrigin.SYNTHETIC:
            return resolved_origin, False, "synthetic", "SYNTHETIC_ORIGIN"
        if is_physical is False:
            return resolved_origin, False, "non_physical", "EXPLICIT_NONPHYSICAL"
        if not origin_is_native:
            return resolved_origin, False, "unverified", "NON_NATIVE_ORIGIN"
        if listener_verified is not True:
            return resolved_origin, False, "unverified", "MISSING_LISTENER_PROOF"
        return resolved_origin, True, "physical_candidate", "REGISTERED_LISTENER_NATIVE"

    def record_observation(
        self,
        action: str,
        *,
        event_uuid: str,
        source: str,
        origin: Optional[str] = None,
        device_uuid: Optional[str] = None,
        device_key: Optional[str] = None,
        session_uuid: Optional[str] = None,
        category: Optional[str] = None,
        db_write_ms: Optional[float] = None,
        notification_ms: Optional[float] = None,
        session_closed: bool = False,
        persisted: Optional[bool] = None,
        duplicate: bool = False,
        is_physical: Optional[bool] = None,
        listener_verified: Optional[bool] = None,
        db: Any = None,
    ) -> dict[str, Any]:
        """Strictly validate F1-F3, F5-F7, F11-F16, F18-F23, F25, and F28-F29 positive evidence."""
        if not self.active_category or self.paused:
            return {"accepted": False, "reason": "no_active_session_or_paused"}

        # RC11: Generic DBT_DEVNODES_CHANGED / bus-change notifications MUST NEVER enter the acceptance state machine,
        # overwrite last_rejection_reason, change awaiting_action, or count as cycles.
        if str(action or "").strip().lower() == "change":
            return {"accepted": False, "reason": "generic_bus_change_ignored"}

        rec = self.records[self.active_category]
        if self._is_terminal(rec):
            return self._reject(rec, "SESSION_ALREADY_COMPLETE")
        self.last_native_notification_at = utc_now_iso()
        if action in ("arrival", "bind"):
            self.last_connection_status = "connected"
            if device_key or device_uuid:
                self.last_detected_device_name = self.last_detected_device_name or device_key or device_uuid
        elif action in ("removal", "unbind"):
            self.last_connection_status = "disconnected"
        if category:
            self.last_observed_category = str(category).strip()

        # F15: Empty event_uuid MUST NEVER advance a cycle
        ev_id = str(event_uuid or "").strip()
        if not ev_id:
            rec.missed_events += 1
            return self._reject(rec, "MISSING_EVENT_ID", set_incomplete=True, note="Blank event_uuid rejected.")

        # Duplicate event_uuid MUST NEVER advance a cycle
        if duplicate or ev_id in self._seen_event_uuids:
            rec.duplicate_events += 1
            return self._reject(rec, "duplicate_event_uuid")

        # F13 & F21: Independently resolved category is MANDATORY in physical mode;
        # missing/unresolved or mismatched categories NEVER advance a cycle!
        norm_cat = str(category or "").strip()
        if self.active_mode == "physical" and not norm_cat:
            rec.unrelated_events += 1
            return self._reject(rec, "CATEGORY_UNKNOWN", set_incomplete=True, note="Observed category unresolved.")
        if norm_cat and norm_cat.lower() != self.active_category.strip().lower():
            rec.unrelated_events += 1
            return self._reject(rec, "unrelated_category", note=f"Expected '{self.active_category}', observed '{norm_cat}'.")

        # F22: Canonical device identity is MANDATORY on both sides in physical mode
        norm_key = (device_key or device_uuid or "").strip().upper()
        if self.active_mode == "physical" and not norm_key:
            rec.identity_errors += 1
            return self._reject(rec, "MISSING_DEVICE_IDENTITY", set_incomplete=True, note="Missing canonical device identity.")

        resolved_origin, effective_physical, decision, decision_reason = self._classify_observation(
            source=source,
            origin=origin,
            is_physical=is_physical,
            listener_verified=listener_verified,
        )
        if decision == "synthetic":
            self._has_synthetic_in_run = True
        elif decision == "non_physical":
            self._has_nonphysical_in_run = True
        elif decision == "unverified":
            self._has_unverified_origin_in_run = True

        if db_write_ms is not None:
            rec.db_write_latency_ms = round(db_write_ms, 2)
        if notification_ms is not None:
            rec.notification_latency_ms = round(notification_ms, 2)

        norm_sess = str(session_uuid or "").strip() or None
        self._seen_event_uuids.add(ev_id)

        # F25: In physical mode, `persisted` MUST be explicitly True (None/omitted or False NEVER qualifies!).
        # Synthetic workflows preserve convenience when omitted (None), while still rejecting explicit False.
        effective_persisted = (persisted is True) if self.active_mode == "physical" else (persisted is not False)

        if action in ("arrival", "bind") and self.awaiting_action == "insert":
            if not effective_persisted:
                rec.missed_events += 1
                return self._reject(rec, "ARRIVAL_NOT_PERSISTED", set_incomplete=True, note="Arrival persistence evidence missing or failed.")
            # F14: Physical mode requires non-empty session_uuid on arrival
            if self.active_mode == "physical" and not norm_sess:
                return self._reject(rec, "EVIDENCE_INCOMPLETE", set_incomplete=True, note="Missing arrival session_uuid.")

            # F16: Allocate ONE cycle UUID for the whole arrival -> removal cycle
            cycle_id = str(uuid.uuid4())
            self._current_cycle_uuid = cycle_id
            entry = {
                "test_run_uuid": rec.test_run_uuid,
                "cycle_uuid": cycle_id,
                "endpoint_id": self.endpoint_id,
                "category": self.active_category,
                "observed_category": norm_cat or None,
                "action": action,
                "event_uuid": ev_id,
                "device_uuid": device_uuid,
                "device_key": norm_key,
                "session_uuid": norm_sess,
                "source": source,
                "origin": resolved_origin.value,
                "is_physical": effective_physical,
                "decision": decision,
                "decision_reason": decision_reason,
                "persisted": bool(persisted is True),
                "session_closed": bool(session_closed),
                "timestamp": utc_now_iso(),
            }
            self.cycle_events.append(entry)
            self._open_arrival = entry
            self.awaiting_action = "remove"
            self.last_rejection_reason = None
            self.last_connection_status = "connected"
            if norm_cat:
                self.last_observed_category = norm_cat
            if self.classification_status in ("idle", "CLASSIFICATION_PENDING"):
                self.classification_status = "CLASSIFICATION_RESOLVED"
            self.last_accepted_event = f"{entry['timestamp']} | arrival | {norm_cat or 'unresolved'}"
            rec.status = "WAITING_FOR_REMOVAL"
            rec.recorded_at = utc_now_iso()
            self.save_progress()
            return {"accepted": True, "awaiting": self.awaiting_action, "cycle_uuid": cycle_id, "cycles_completed": rec.cycles_completed, "status": rec.status, "decision": decision, "decision_reason": decision_reason}

        if action in ("removal", "unbind") and self.awaiting_action == "remove":
            # F6 & F25: Removal persistence verification (strictly required in physical mode!)
            if not effective_persisted:
                rec.missed_events += 1
                return self._reject(rec, "REMOVAL_NOT_PERSISTED", set_incomplete=True, note="Removal persistence evidence missing or failed.")

            arr = self._open_arrival or {}
            arr_key = str(arr.get("device_key") or "").strip().upper()
            arr_sess = arr.get("session_uuid")
            arr_ev = str(arr.get("event_uuid") or "").strip()
            cycle_id = str(arr.get("cycle_uuid") or self._current_cycle_uuid or uuid.uuid4())

            # F16: Removal record reuses the exact cycle_uuid of its paired arrival
            entry = {
                "test_run_uuid": rec.test_run_uuid,
                "cycle_uuid": cycle_id,
                "endpoint_id": self.endpoint_id,
                "category": self.active_category,
                "observed_category": norm_cat or None,
                "action": action,
                "event_uuid": ev_id,
                "device_uuid": device_uuid,
                "device_key": norm_key,
                "session_uuid": norm_sess,
                "source": source,
                "origin": resolved_origin.value,
                "is_physical": effective_physical,
                "decision": decision,
                "decision_reason": decision_reason,
                "persisted": bool(persisted is True),
                "session_closed": bool(session_closed),
                "timestamp": utc_now_iso(),
            }

            # RC12: Reject mismatched/invalid removals into `rejected_events` BEFORE appending to `cycle_events`
            # so a stray child interface or unrelated device removal NEVER poisons a valid cycle with `expected_2_events_got_3`!
            if arr_ev and arr_ev == ev_id:
                rec.duplicate_events += 1
                self.rejected_events.append(dict(entry, rejection_reason="duplicate_event_uuid"))
                return self._reject(rec, "duplicate_event_uuid")

            # Same run check
            if arr.get("test_run_uuid") and arr.get("test_run_uuid") != rec.test_run_uuid:
                rec.identity_errors += 1
                self.rejected_events.append(dict(entry, rejection_reason="RUN_MISMATCH"))
                return self._reject(rec, "RUN_MISMATCH", set_incomplete=True, note="Arrival and removal belong to different runs.")

            # F22: Device identity correlation (both sides mandatory in physical mode)
            if self.active_mode == "physical" and (not arr_key or not norm_key):
                rec.identity_errors += 1
                self.rejected_events.append(dict(entry, rejection_reason="MISSING_DEVICE_IDENTITY"))
                return self._reject(rec, "MISSING_DEVICE_IDENTITY", set_incomplete=True, note="Missing canonical device identity.")
            if arr_key and norm_key and arr_key != norm_key:
                rec.identity_errors += 1
                rec.unrelated_events += 1
                self.rejected_events.append(dict(entry, rejection_reason="DEVICE_MISMATCH"))
                return self._reject(rec, "DEVICE_MISMATCH", set_incomplete=True, note=f"Device mismatch: arrival={arr_key} vs removal={norm_key}.")
            if arr_key and not norm_key:
                rec.identity_errors += 1
                self.rejected_events.append(dict(entry, rejection_reason="EVIDENCE_INCOMPLETE"))
                return self._reject(rec, "EVIDENCE_INCOMPLETE", set_incomplete=True, note="Missing removal device identity.")

            # F14 & F5: Both arrival and removal session_uuids required in physical mode; must match!
            if self.active_mode == "physical" and (not arr_sess or not norm_sess):
                self.rejected_events.append(dict(entry, rejection_reason="EVIDENCE_INCOMPLETE"))
                return self._reject(rec, "EVIDENCE_INCOMPLETE", set_incomplete=True, note="Missing required session_uuid.")
            if norm_sess and norm_sess in self._completed_session_uuids:
                rec.duplicate_events += 1
                self.rejected_events.append(dict(entry, rejection_reason="duplicate_session_uuid"))
                return self._reject(rec, "duplicate_session_uuid")
            if arr_sess and norm_sess and arr_sess != norm_sess:
                rec.identity_errors += 1
                self.rejected_events.append(dict(entry, rejection_reason="SESSION_MISMATCH"))
                return self._reject(rec, "SESSION_MISMATCH", set_incomplete=True, note=f"Session mismatch: arrival={arr_sess} vs removal={norm_sess}")

            # Confirmed session closure is MANDATORY
            if session_closed is not True:
                self.rejected_events.append(dict(entry, rejection_reason="SESSION_NOT_CLOSED"))
                return self._reject(rec, "SESSION_NOT_CLOSED", set_incomplete=True, note="Removal observed without confirmed session closure.")

            # All pre-checks passed -> append paired removal event to cycle_events for verification
            self.cycle_events.append(entry)

            pair_physical = bool(arr.get("is_physical") is True and effective_physical is True)

            # F34: In physical mode, synthetic/non-physical/unverified pairs MUST NEVER advance physical progress,
            # consume the target, or terminate the operator run! Preserve the observation & keep awaiting next plug.
            if self.active_mode == "physical" and not pair_physical:
                self._open_arrival = None
                self._current_cycle_uuid = None
                self.awaiting_action = "insert"
                if self._has_synthetic_in_run or decision == "synthetic":
                    rej_reason = "SYNTHETIC_NOT_COUNTED_IN_PHYSICAL_RUN"
                    rec.status = "WAITING_FOR_INSERTION"
                elif decision == "non_physical":
                    rej_reason = "NON_PHYSICAL_NOT_COUNTED"
                    rec.status = "WAITING_FOR_INSERTION"
                else:
                    rej_reason = decision_reason or "UNVERIFIED_ORIGIN"
                    rec.status = "WAITING_FOR_INSERTION"
                # Reset per-pair flags so a subsequent valid real pair can still qualify cleanly!
                self._has_synthetic_in_run = False
                self._has_nonphysical_in_run = False
                self._has_unverified_origin_in_run = False
                self.last_rejection_reason = rej_reason
                rec.notes = f"Non-qualifying pair ignored: {rej_reason}."
                rec.recorded_at = utc_now_iso()
                self.save_progress()
                return {
                    "accepted": False,
                    "reason": rej_reason,
                    "awaiting": self.awaiting_action,
                    "cycle_uuid": cycle_id,
                    "cycles_completed": rec.cycles_completed,
                    "status": rec.status,
                    "decision": decision,
                    "decision_reason": decision_reason,
                }

            # F33: Every physical entry point MUST supply a DB verifier before awarding credit!
            if self.active_mode == "physical" and db is None:
                entry["decision"] = "verification_pending"
                entry["decision_reason"] = "DB_VERIFICATION_REQUIRED"
                return self._reject(
                    rec,
                    "DB_VERIFICATION_REQUIRED",
                    set_incomplete=True,
                    note="Physical cycle requires committed database verification.",
                )

            # F31 & F32: Validate initial eligibility -> atomically bind both links -> verify final persisted binding!
            if self.active_mode == "physical" and pair_physical and db is not None:
                elig = self.verify_linked_records(db, cycle_id, require_bound_run_cycle=False)
                if not elig.get("ok"):
                    reason = str(elig.get("reason") or "LINK_VERIFICATION_FAILED")
                    entry["decision"] = "verification_failed"
                    entry["decision_reason"] = reason
                    return self._reject(rec, reason, set_incomplete=True, note=f"Committed DB evidence verification failed: {reason}")
                try:
                    from cybershield.database.consistency import update_event_link_run_cycle
                    update_event_link_run_cycle(
                        db, [arr_ev, ev_id], test_run_uuid=rec.test_run_uuid, cycle_uuid=cycle_id
                    )
                except Exception as exc:
                    reason = f"link_write_failed: {exc}"
                    entry["decision"] = "verification_failed"
                    entry["decision_reason"] = reason
                    return self._reject(rec, reason, set_incomplete=True, note=f"Atomic link binding failed: {exc}")
                final_chk = self.verify_linked_records(db, cycle_id, require_bound_run_cycle=True)
                if not final_chk.get("ok"):
                    reason = str(final_chk.get("reason") or "FINAL_LINK_VERIFICATION_FAILED")
                    entry["decision"] = "verification_failed"
                    entry["decision_reason"] = reason
                    return self._reject(rec, reason, set_incomplete=True, note=f"Final DB link verification failed: {reason}")

            if norm_sess:
                self._completed_session_uuids.add(norm_sess)
            self._open_arrival = None
            self._current_cycle_uuid = None
            rec.cycles_completed += 1
            self.last_rejection_reason = None
            self.last_connection_status = "disconnected"
            self.last_accepted_event = f"{entry['timestamp']} | removal | cycle {rec.cycles_completed}/{rec.target_cycles} verified"
            if rec.cycles_completed >= rec.target_cycles:
                if rec.missed_events > 0 or rec.identity_errors > 0:
                    rec.status = "FAILED"
                elif self.active_mode == "synthetic":
                    rec.status = "SYNTHETIC_PASS"
                else:
                    rec.status = "PHYSICAL_PASS"
                self.awaiting_action = "complete"
            else:
                rec.status = "WAITING_FOR_INSERTION"
                self.awaiting_action = "insert"
            rec.recorded_at = utc_now_iso()
            self.save_progress()
            return {"accepted": True, "awaiting": self.awaiting_action, "cycle_uuid": cycle_id, "cycles_completed": rec.cycles_completed, "status": rec.status, "decision": decision, "decision_reason": decision_reason}

        return self._reject(rec, "unexpected_action_for_state")

    def verify_linked_records(self, db: Any, cycle_uuid: str, *, require_bound_run_cycle: bool = True) -> dict[str, Any]:
        """Strictly verify committed DB events, closed session, device/endpoint/run ownership, and event_session_links (F26, F28, F29, F32)."""
        pair = [e for e in self.cycle_events if e.get("cycle_uuid") == cycle_uuid]
        if len(pair) != 2:
            return {"ok": False, "reason": f"expected_2_events_got_{len(pair)}"}
        arr, rem = pair[0], pair[1]
        if arr.get("action") not in ("arrival", "bind") or rem.get("action") not in ("removal", "unbind"):
            return {"ok": False, "reason": "invalid_action_order"}
        # F29: BOTH test_run_uuid values MUST be nonblank, identical, and belong to a known run (active or archived)
        arr_run = str(arr.get("test_run_uuid") or "").strip()
        rem_run = str(rem.get("test_run_uuid") or "").strip()
        if not arr_run or not rem_run:
            return {"ok": False, "reason": "missing_run_id"}
        if arr_run != rem_run:
            return {"ok": False, "reason": "run_mismatch"}
        known_runs = {str(r.test_run_uuid).strip() for r in self.records.values() if r.test_run_uuid}
        known_runs.update(str(h.get("test_run_uuid") or "").strip() for h in self.run_history if h.get("test_run_uuid"))
        if known_runs and arr_run not in known_runs:
            return {"ok": False, "reason": "unknown_run_id"}
        if not arr.get("event_uuid") or not rem.get("event_uuid") or arr["event_uuid"] == rem["event_uuid"]:
            return {"ok": False, "reason": "invalid_event_uuids"}
        try:
            ev_rows = {
                r["event_uuid"]: r
                for r in db.fetch_all(
                    "SELECT event_uuid, endpoint_id, device_uuid FROM security_events WHERE event_uuid IN (?, ?)",
                    (arr["event_uuid"], rem["event_uuid"]),
                )
            }
            if len(ev_rows) != 2:
                return {"ok": False, "reason": "events_missing_in_db"}
            sess_uuid = arr.get("session_uuid")
            if not sess_uuid or sess_uuid != rem.get("session_uuid"):
                return {"ok": False, "reason": "session_mismatch"}
            arr_dev = str(arr.get("device_uuid") or "").strip()
            rem_dev = str(rem.get("device_uuid") or "").strip()
            if arr_dev and rem_dev and arr_dev != rem_dev:
                return {"ok": False, "reason": "device_mismatch"}
            expected_dev = arr_dev or rem_dev
            s_row = db.fetch_one(
                "SELECT device_uuid, endpoint_id, disconnected_at FROM device_sessions WHERE session_uuid = ?",
                (sess_uuid,),
            )
            if s_row is None or s_row["disconnected_at"] is None:
                return {"ok": False, "reason": "session_not_closed_in_db"}
            if expected_dev and str(s_row["device_uuid"]) != expected_dev:
                return {"ok": False, "reason": "session_device_mismatch"}
            ep_a = str(ev_rows[arr["event_uuid"]]["endpoint_id"])
            ep_r = str(ev_rows[rem["event_uuid"]]["endpoint_id"])
            if ep_a != ep_r or str(s_row["endpoint_id"]) != ep_a:
                return {"ok": False, "reason": "endpoint_mismatch"}
            has_links_tbl = bool(
                db.fetch_one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_session_links'")
            )
            if not has_links_tbl:
                return {"ok": False, "reason": "event_session_links_missing"}
            links = {
                r["event_uuid"]: r
                for r in db.fetch_all(
                    "SELECT event_uuid, device_uuid, session_uuid, endpoint_id, action, test_run_uuid, cycle_uuid FROM event_session_links WHERE event_uuid IN (?, ?)",
                    (arr["event_uuid"], rem["event_uuid"]),
                )
            }
            if len(links) != 2:
                return {"ok": False, "reason": "event_session_links_missing"}
            for ev_entry in (arr, rem):
                lnk = links[ev_entry["event_uuid"]]
                if str(lnk["session_uuid"]) != sess_uuid:
                    return {"ok": False, "reason": "event_link_session_mismatch"}
                if str(lnk["device_uuid"]) != str(s_row["device_uuid"]):
                    return {"ok": False, "reason": "event_link_device_mismatch"}
                if str(lnk["endpoint_id"]) != str(s_row["endpoint_id"]):
                    return {"ok": False, "reason": "event_link_endpoint_mismatch"}
                if str(lnk["action"]) != str(ev_entry["action"]):
                    return {"ok": False, "reason": "event_link_action_mismatch"}
                lnk_run = str(lnk["test_run_uuid"] or "").strip()
                lnk_cyc = str(lnk["cycle_uuid"] or "").strip()
                if require_bound_run_cycle:
                    # F32: Final & archived verification strictly REQUIRE nonblank matching run & cycle IDs!
                    if not lnk_run or lnk_run != arr_run:
                        return {"ok": False, "reason": "event_link_run_missing_or_mismatch"}
                    if not lnk_cyc or lnk_cyc != cycle_uuid:
                        return {"ok": False, "reason": "event_link_cycle_missing_or_mismatch"}
                else:
                    if lnk_run and lnk_run != arr_run:
                        return {"ok": False, "reason": "event_link_run_mismatch"}
                    if lnk_cyc and lnk_cyc != cycle_uuid:
                        return {"ok": False, "reason": "event_link_cycle_mismatch"}
        except Exception as exc:
            return {"ok": False, "reason": f"db_verification_error: {exc}"}
        return {"ok": True, "cycle_uuid": cycle_uuid, "test_run_uuid": arr_run, "session_uuid": sess_uuid, "device_uuid": str(s_row["device_uuid"]), "endpoint_id": ep_a}

    def reconcile_with_db(self, db: Any, *, expected_endpoint_id: Optional[str] = None) -> dict[str, Any]:
        """After restart, verify endpoint ownership and pending open arrival evidence against committed DB records."""
        if expected_endpoint_id and self.endpoint_id and self.endpoint_id != expected_endpoint_id:
            return {"ok": False, "pending": bool(self._open_arrival), "reason": "ENDPOINT_MISMATCH"}
        if not self._open_arrival:
            return {"ok": True, "pending": False}
        ev_id = self._open_arrival.get("event_uuid")
        sess_id = self._open_arrival.get("session_uuid")
        ev_row = db.fetch_one("SELECT endpoint_id FROM security_events WHERE event_uuid = ?", (ev_id,)) if ev_id else None
        s_row = db.fetch_one("SELECT device_uuid, endpoint_id, disconnected_at FROM device_sessions WHERE session_uuid = ?", (sess_id,)) if sess_id else None
        if ev_row is None or s_row is None:
            rec = self.records.get(self.active_category or "")
            if rec and not self._is_terminal(rec):
                rec.status = "INCOMPLETE"
                rec.notes = "Pending arrival evidence missing from DB after restart."
            self._open_arrival = None
            self._current_cycle_uuid = None
            self.awaiting_action = "insert" if self.active_category else "idle"
            self.last_rejection_reason = "RESTART_EVIDENCE_MISSING"
            self.save_progress()
            return {"ok": False, "pending": True, "reason": "RESTART_EVIDENCE_MISSING"}
        if str(ev_row["endpoint_id"]) != str(s_row["endpoint_id"]):
            return {"ok": False, "pending": True, "reason": "ENDPOINT_MISMATCH"}
        if self._open_arrival.get("device_uuid") and str(s_row["device_uuid"]) != str(self._open_arrival["device_uuid"]):
            return {"ok": False, "pending": True, "reason": "SESSION_DEVICE_MISMATCH"}
        if s_row["disconnected_at"] is not None:
            return {"ok": False, "pending": True, "session_closed": True, "reason": "PENDING_SESSION_ALREADY_CLOSED"}
        return {"ok": True, "pending": True, "session_closed": False}

    def save_progress(self) -> None:
        """Atomically persist acceptance progress using same-directory temp file + fsync + os.replace."""
        if not self.progress_path:
            return
        self.progress_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "endpoint_id": self.endpoint_id,
            "active_category": self.active_category,
            "active_mode": self.active_mode,
            "paused": self.paused,
            "awaiting_action": self.awaiting_action,
            "initial_inventory_count": self.initial_inventory_count,
            "current_cycle_uuid": self._current_cycle_uuid,
            "last_rejection_reason": self.last_rejection_reason,
            "classification_status": self.classification_status,
            "last_detected_device_name": self.last_detected_device_name,
            "last_detected_device_path": self.last_detected_device_path,
            "last_observed_category": self.last_observed_category,
            "last_classification_source": self.last_classification_source,
            "last_classification_confidence": self.last_classification_confidence,
            "last_connection_status": self.last_connection_status,
            "last_native_notification_at": self.last_native_notification_at,
            "last_accepted_event": self.last_accepted_event,
            "last_rejected_event": self.last_rejected_event,
            "failed_cycles": self.failed_cycles,
            "has_synthetic_in_run": self._has_synthetic_in_run,
            "has_nonphysical_in_run": self._has_nonphysical_in_run,
            "has_unverified_origin_in_run": self._has_unverified_origin_in_run,
            "seen_event_uuids": sorted(self._seen_event_uuids)[-1000:],
            "completed_session_uuids": sorted(self._completed_session_uuids)[-1000:],
            "open_arrival": self._open_arrival,
            "records": {k: asdict(v) for k, v in self.records.items()},
            "run_history": self.run_history[-200:],
            "cycle_events": self.cycle_events[-500:],
            "rejected_events": self.rejected_events[-200:],
        }
        data = json.dumps(payload, indent=2).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".acc_", suffix=".tmp", dir=str(self.progress_path.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.progress_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def load_progress(self) -> None:
        if not self.progress_path or not self.progress_path.exists():
            return
        try:
            data = json.loads(self.progress_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Acceptance progress root must be a JSON object.")
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            self.last_load_error = f"Invalid acceptance progress file ignored: {exc}"
            self.active_category = None
            self.awaiting_action = "idle"
            return

        self.last_load_error = None
        if data.get("endpoint_id"):
            self.endpoint_id = str(data.get("endpoint_id"))
        self.active_category = data.get("active_category")
        self.active_mode = str(data.get("active_mode", "physical"))
        self.paused = bool(data.get("paused", False))
        self.awaiting_action = str(data.get("awaiting_action", "idle"))
        self.initial_inventory_count = int(data.get("initial_inventory_count", 0))
        self._current_cycle_uuid = data.get("current_cycle_uuid")
        self.last_rejection_reason = data.get("last_rejection_reason")
        self.classification_status = str(data.get("classification_status") or "idle")
        self.last_detected_device_name = data.get("last_detected_device_name")
        self.last_detected_device_path = data.get("last_detected_device_path")
        self.last_observed_category = data.get("last_observed_category")
        self.last_classification_source = data.get("last_classification_source")
        self.last_classification_confidence = data.get("last_classification_confidence")
        self.last_connection_status = str(data.get("last_connection_status") or "disconnected")
        self.last_native_notification_at = data.get("last_native_notification_at")
        self.last_accepted_event = data.get("last_accepted_event")
        self.last_rejected_event = data.get("last_rejected_event")
        self.failed_cycles = int(data.get("failed_cycles") or 0)
        self._has_synthetic_in_run = bool(data.get("has_synthetic_in_run", False))
        self._has_nonphysical_in_run = bool(data.get("has_nonphysical_in_run", False))
        self._has_unverified_origin_in_run = bool(data.get("has_unverified_origin_in_run", False))
        self._seen_event_uuids = set(data.get("seen_event_uuids") or [])
        self._completed_session_uuids = set(data.get("completed_session_uuids") or [])
        self._open_arrival = data.get("open_arrival")
        self.run_history = list(data.get("run_history") or [])
        self.cycle_events = list(data.get("cycle_events", []))
        self.rejected_events = list(data.get("rejected_events") or [])
        for k, v in (data.get("records") or {}).items():
            if k in self.records and isinstance(v, dict):
                v = dict(v)
                v.setdefault("started_at", v.get("recorded_at", utc_now_iso()))
                try:
                    self.records[k] = AcceptanceTestRecord(**v)
                except TypeError:
                    continue

    def export_json(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({
                "records": {k: asdict(v) for k, v in self.records.items()},
                "run_history": self.run_history,
                "cycle_events": self.cycle_events,
            }, indent=2),
            encoding="utf-8",
        )
        return out_path

    def export_markdown(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_acceptance_markdown(list(self.records.values())), encoding="utf-8")
        return out_path


def build_default_acceptance_suite() -> list[AcceptanceTestRecord]:
    return [AcceptanceTestRecord(category=cat) for cat in ACCEPTANCE_CATEGORIES]


def render_acceptance_markdown(records: list[AcceptanceTestRecord]) -> str:
    lines = [
        "# Hardware Acceptance Test Report",
        "",
        "All entries default to `VALIDATION_PENDING` until performed physically by an authorized administrator.",
        "Synthetic checks produce `SYNTHETIC_PASS`; non-physical overrides produce `NON_PHYSICAL`; unverified origins produce `UNVERIFIED_ORIGIN`; none can produce `PHYSICAL_PASS`.",
        "Trust boundary: a local OS device notification alone confirms registered collector receipt, never human physical action.",
        "",
        "| Category | Mode | Status | Cycles | Target | Detect (ms) | DB Write (ms) | Missed | Duplicates | Mismatches | Notes |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in records:
        lines.append(
            f"| {r.category} | `{r.mode}` | `{r.status}` | {r.cycles_completed} | {r.target_cycles} | "
            f"{r.detection_latency_ms if r.detection_latency_ms is not None else '-'} | "
            f"{r.db_write_latency_ms if r.db_write_latency_ms is not None else '-'} | "
            f"{r.missed_events} | {r.duplicate_events} | {r.identity_errors} | {r.notes or '-'} |"
        )
    return "\n".join(lines) + "\n"
