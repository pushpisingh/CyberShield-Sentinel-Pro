"""Hardware inventory reconciliation, deduplication, and event generation."""

from __future__ import annotations

import json
import uuid
from typing import Any, Optional

from cybershield.collectors.base import CollectionResult
from cybershield.core.constants import Certainty, EventType, RiskSeverity
from cybershield.core.time_utils import seconds_between, utc_now_iso
from cybershield.database.connection import Database
from cybershield.hardware.event_origin import is_older_timestamp, parse_utc_epoch
from cybershield.hardware.identity import (
    compute_device_fingerprint,
    compute_identity_confidence,
    resolve_canonical_device_uuid,
)
from cybershield.hardware.session_manager import SessionManager
from cybershield.models.schemas import DeviceRecord, ObservationEvent
from cybershield.security.crypto import canonical_json, compute_sha256


class HardwareInventoryEngine:
    """Reconciles collected hardware snapshots with SQLite and emits normalized lifecycle events."""

    def __init__(self, db: Database, endpoint_id: str = "local") -> None:
        self.db = db
        self.endpoint_id = endpoint_id
        self.sessions = SessionManager(db)

    def ensure_endpoint(self, host_info: dict[str, Any], coverage_status: str = "active") -> None:
        now = utc_now_iso()
        hostname = str(host_info.get("hostname") or self.endpoint_id)
        self.db.execute(
            """
            INSERT INTO endpoints
                (endpoint_id, hostname, os_name, os_version, architecture, manufacturer, model,
                 bios_version, deployment_mode, last_seen, health_status, coverage_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'standalone', ?, 'healthy', ?, ?)
            ON CONFLICT(endpoint_id) DO UPDATE SET
                hostname = excluded.hostname,
                os_name = COALESCE(excluded.os_name, endpoints.os_name),
                os_version = COALESCE(excluded.os_version, endpoints.os_version),
                architecture = COALESCE(excluded.architecture, endpoints.architecture),
                manufacturer = COALESCE(excluded.manufacturer, endpoints.manufacturer),
                model = COALESCE(excluded.model, endpoints.model),
                bios_version = COALESCE(excluded.bios_version, endpoints.bios_version),
                last_seen = excluded.last_seen,
                health_status = 'healthy',
                coverage_status = excluded.coverage_status
            """,
            (
                self.endpoint_id,
                hostname,
                host_info.get("os_name"),
                host_info.get("os_version"),
                host_info.get("architecture"),
                host_info.get("manufacturer"),
                host_info.get("model"),
                host_info.get("bios_version"),
                now,
                coverage_status,
                now,
            ),
        )

    def reconcile(self, collection: CollectionResult, is_initial_scan: bool = False) -> list[ObservationEvent]:
        """Persist a CollectionResult and return generated ObservationEvent objects."""
        now = collection.collected_at or utc_now_iso()
        coverage = "partial" if collection.unavailable_sources else "full"
        self.ensure_endpoint(collection.host_info, coverage_status=coverage)

        existing_rows = self.db.fetch_all(
            "SELECT * FROM hardware_devices WHERE endpoint_id = ?", (self.endpoint_id,)
        )
        existing: dict[str, dict[str, Any]] = {r["device_uuid"]: dict(r) for r in existing_rows}
        seen_uuids: set[str] = set()
        events: list[ObservationEvent] = []

        for dev in collection.devices:
            dev.endpoint_id = self.endpoint_id
            canonical_uuid, _matched = resolve_canonical_device_uuid(
                self.db,
                self.endpoint_id,
                instance_id=dev.instance_id,
                serial_number=dev.serial_number,
                vendor_id=dev.vendor_id,
                product_id=dev.product_id,
                mac_address=dev.mac_address,
                hardware_class=dev.hardware_class,
                port_info=dev.port_info,
                name=dev.name,
            )
            dev.device_uuid = canonical_uuid
            dev.identity_confidence = compute_identity_confidence(dev)
            seen_uuids.add(dev.device_uuid)
            snap_hash = compute_sha256(canonical_json({
                "name": dev.name,
                "manufacturer": dev.manufacturer,
                "model": dev.model,
                "serial_number": dev.serial_number,
                "firmware_version": dev.firmware_version,
                "driver_version": dev.driver_version,
                "hardware_class": dev.hardware_class,
                "mac_address": dev.mac_address,
                "capabilities": dev.capabilities,
            }))

            prev = existing.get(dev.device_uuid)
            if prev is None:
                self._insert_device(dev, now)
                existing[dev.device_uuid] = {
                    "device_uuid": dev.device_uuid,
                    "connected": 1,
                    "last_observed": now,
                    "approval_status": dev.approval_status,
                    "hardware_class": dev.hardware_class,
                    "firmware_version": dev.firmware_version,
                    "metadata_json": json.dumps(dev.metadata, sort_keys=True),
                    "name": dev.name,
                }
                self._open_session(dev.device_uuid, now, dev.monitoring_source)
                self._record_observation(dev, now, snap_hash, True)
                self._record_identifiers(dev, now)

                ev_type = self._connect_event_type(dev, is_initial_scan)
                sev = RiskSeverity.LOW.value if dev.hardware_class in ("usb_unknown", "unknown") else RiskSeverity.INFORMATIONAL.value
                ev = self._emit_event(
                    ev_type=ev_type,
                    device=dev,
                    summary=f"{'Initial observation' if is_initial_scan else 'Connected'}: {dev.name} ({dev.hardware_class})",
                    severity=sev,
                    details={"hardware_class": dev.hardware_class, "bus_type": dev.bus_type, "approval_status": dev.approval_status},
                    timestamp=now,
                )
                events.append(ev)
            else:
                # Bidirectional stale-inventory safety (F4): compare normalized UTC epochs!
                # An older or malformed positive inventory snapshot (e.g. T12 processed after T15 removal)
                # MUST NOT reopen a closed session or flip connected back to 1.
                if is_older_timestamp(now, prev.get("last_observed")):
                    self._record_observation(dev, now, snap_hash, True)
                    continue

                # Reconnected?
                fw_changed = (
                    dev.firmware_version
                    and prev.get("firmware_version")
                    and dev.firmware_version != prev.get("firmware_version")
                )
                meta_changed = (
                    dev.hardware_class in ("secure_boot", "tpm", "chassis_intrusion")
                    and json.dumps(dev.metadata, sort_keys=True) != (prev.get("metadata_json") or "{}")
                )

                applied, was_connected, approval_at_tx = self._apply_positive_transition(dev, now)
                self._record_observation(dev, now, snap_hash, True)
                if not applied:
                    continue

                if not was_connected:
                    ev = self._emit_event(
                        ev_type=EventType.DEVICE_RECONNECTED.value,
                        device=dev,
                        summary=f"Reconnected: {dev.name} ({dev.hardware_class})",
                        severity=RiskSeverity.HIGH.value if approval_at_tx == "restricted" else RiskSeverity.INFORMATIONAL.value,
                        details={"hardware_class": dev.hardware_class, "approval_status": approval_at_tx},
                        timestamp=now,
                    )
                    events.append(ev)

                if fw_changed:
                    ev = self._emit_event(
                        ev_type=EventType.FIRMWARE_VERSION_CHANGED.value,
                        device=dev,
                        summary=f"Firmware changed on {dev.name}: {prev.get('firmware_version')} -> {dev.firmware_version}",
                        severity=RiskSeverity.MEDIUM.value,
                        details={
                            "hardware_class": dev.hardware_class,
                            "previous_version": prev.get("firmware_version"),
                            "current_version": dev.firmware_version,
                            "status": "UNEXPECTED_VERSION",
                        },
                        timestamp=now,
                    )
                    events.append(ev)

                if meta_changed:
                    ev = self._emit_event(
                        ev_type=EventType.DEVICE_CHANGED.value,
                        device=dev,
                        summary=f"Security state changed on {dev.name}",
                        severity=RiskSeverity.HIGH.value,
                        details={
                            "hardware_class": dev.hardware_class,
                            "state_changed": True,
                            "previous": json.loads(prev.get("metadata_json") or "{}"),
                            "current": dev.metadata,
                            "intrusion_active": bool(dev.metadata.get("intrusion_active")),
                        },
                        timestamp=now,
                    )
                    events.append(ev)

        # Disconnected devices: ONLY mark absent devices disconnected when PnP inventory coverage is COMPLETE.
        # Optional security-chip sources (`tpm`, `secure_boot`, `chassis_intrusion`) being absent on older laptops
        # MUST NOT block disconnect reconciliation for USB/Bluetooth/disk peripherals (RC15).
        optional_non_pnp = {"tpm", "secure_boot", "chassis_intrusion"}
        unav_keys = {str(k).strip().lower() for k in (collection.unavailable_sources or {}).keys()}
        blocking_unav = unav_keys - optional_non_pnp
        partial_inventory = bool(blocking_unav)
        if not partial_inventory:
            for dev_uuid, prev in existing.items():
                if dev_uuid not in seen_uuids and bool(prev["connected"]):
                    if str(prev.get("hardware_class") or "").lower() in unav_keys:
                        continue
                    if is_older_timestamp(now, prev.get("last_observed")):
                        continue
                    closed_dur = self._apply_absent_disconnect(dev_uuid, now)
                    if closed_dur is None:
                        continue
                    ev_type = (
                        EventType.NETWORK_ADAPTER_REMOVED.value
                        if prev["hardware_class"] in ("network_controller", "usb_network")
                        else EventType.DEVICE_DISCONNECTED.value
                    )
                    ev = ObservationEvent(
                        event_type=ev_type,
                        endpoint_id=self.endpoint_id,
                        device_uuid=dev_uuid,
                        asset_name=prev["name"],
                        timestamp=now,
                        certainty=Certainty.OBSERVED_CHANGE.value,
                        source="reconciler",
                        severity=RiskSeverity.INFORMATIONAL.value,
                        summary=f"Disconnected: {prev['name']} ({prev['hardware_class']})",
                        details={"hardware_class": prev["hardware_class"]},
                        dedup_key=f"{ev_type}:{dev_uuid}:{now[:16]}",
                    )
                    self.db.append_event(
                        ev.event_uuid, ev.event_type, ev.endpoint_id, ev.summary,
                        device_uuid=ev.device_uuid, asset_name=ev.asset_name,
                        timestamp=ev.timestamp, certainty=ev.certainty, source=ev.source,
                        severity=ev.severity, details=ev.details, dedup_key=ev.dedup_key,
                    )
                    events.append(ev)

        # Record unavailable collectors truthfully as monitoring gaps
        for source_name, reason in collection.unavailable_sources.items():
            dedup = f"GAP:{source_name}:{now[:13]}"
            already = self.db.fetch_one("SELECT 1 FROM security_events WHERE dedup_key = ?", (dedup,))
            if not already:
                ev = ObservationEvent(
                    event_type=EventType.MONITORING_GAP.value,
                    endpoint_id=self.endpoint_id,
                    asset_name=source_name,
                    timestamp=now,
                    certainty=Certainty.UNAVAILABLE.value,
                    source=source_name,
                    severity=RiskSeverity.LOW.value,
                    summary=f"Monitoring source unavailable: {source_name}",
                    details={"reason": "coverage_gap", "detail": reason},
                    dedup_key=dedup,
                )
                self.db.append_event(
                    ev.event_uuid, ev.event_type, ev.endpoint_id, ev.summary,
                    asset_name=ev.asset_name, timestamp=ev.timestamp, certainty=ev.certainty,
                    source=ev.source, severity=ev.severity, details=ev.details, dedup_key=ev.dedup_key,
                )
                events.append(ev)

        return events

    def _connect_event_type(self, dev: DeviceRecord, is_initial_scan: bool) -> str:
        if is_initial_scan:
            return EventType.DEVICE_OBSERVED.value
        if dev.hardware_class in ("network_controller", "usb_network", "usb_tethering"):
            return EventType.NETWORK_ADAPTER_ADDED.value
        if dev.hardware_class in ("bluetooth_peripheral", "usb_bluetooth"):
            return EventType.BLUETOOTH_CONNECTED.value
        if dev.hardware_class == "usb_storage":
            return EventType.STORAGE_MOUNTED.value
        return EventType.DEVICE_CONNECTED.value

    def _insert_device(self, dev: DeviceRecord, now: str) -> None:
        self.db.execute(
            """
            INSERT INTO hardware_devices (
                device_uuid, endpoint_id, name, manufacturer, model, vendor_id, product_id,
                serial_number, hardware_revision, firmware_version, driver_version, instance_id,
                hardware_class, device_subclass, bus_type, connection_type, port_info, parent_device,
                child_interfaces_json, capabilities_json, storage_capacity_bytes, mac_address,
                ip_address, os_path, first_observed, last_observed, connected, approval_status,
                owner, department, asset_tag, baseline_version, integrity_status,
                identity_confidence, risk_score, monitoring_source, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dev.device_uuid, dev.endpoint_id, dev.name, dev.manufacturer, dev.model,
                dev.vendor_id, dev.product_id, dev.serial_number, dev.hardware_revision,
                dev.firmware_version, dev.driver_version, dev.instance_id, dev.hardware_class,
                dev.device_subclass, dev.bus_type, dev.connection_type, dev.port_info,
                dev.parent_device, json.dumps(dev.child_interfaces), json.dumps(dev.capabilities),
                dev.storage_capacity_bytes, dev.mac_address, dev.ip_address, dev.os_path,
                dev.first_observed or now, now, dev.approval_status, dev.owner, dev.department,
                dev.asset_tag, dev.baseline_version, dev.integrity_status,
                dev.identity_confidence, dev.risk_score, dev.monitoring_source,
                json.dumps(dev.metadata, sort_keys=True),
            ),
        )

    def _apply_positive_transition(self, dev: DeviceRecord, now: str) -> tuple[bool, bool, str]:
        """Atomically re-check authoritative DB state & update device + open session if reconnecting.

        Returns `(applied, was_connected, approval_status)`.
        """
        scan_epoch = parse_utc_epoch(now)
        with self.db.transaction() as conn:
            cur = conn.execute(
                "SELECT connected, last_observed, approval_status FROM hardware_devices WHERE device_uuid = ?",
                (dev.device_uuid,),
            ).fetchone()
            if cur is None:
                return False, False, dev.approval_status
            if is_older_timestamp(now, cur["last_observed"]):
                return False, bool(cur["connected"]), str(cur["approval_status"])
            was_connected = bool(cur["connected"])
            cur_last = str(cur["last_observed"] or "")
            cur_epoch = parse_utc_epoch(cur_last)
            new_last = now if (cur_epoch is None or (scan_epoch is not None and scan_epoch >= cur_epoch)) else cur_last
            upd = conn.execute(
                """
                UPDATE hardware_devices SET
                    name = ?, manufacturer = COALESCE(?, manufacturer), model = COALESCE(?, model),
                    vendor_id = COALESCE(?, vendor_id), product_id = COALESCE(?, product_id),
                    serial_number = COALESCE(?, serial_number),
                    hardware_class = CASE WHEN ? != 'unknown' THEN ? ELSE hardware_class END,
                    firmware_version = COALESCE(?, firmware_version), driver_version = COALESCE(?, driver_version),
                    ip_address = COALESCE(?, ip_address), mac_address = COALESCE(?, mac_address),
                    last_observed = ?,
                    connected = 1,
                    integrity_status = CASE WHEN integrity_status = 'preliminary' THEN 'verified' ELSE integrity_status END,
                    identity_confidence = MAX(identity_confidence, ?),
                    monitoring_source = ?, metadata_json = ?
                WHERE device_uuid = ? AND last_observed = ? AND connected = ?
                """,
                (
                    dev.name, dev.manufacturer, dev.model,
                    dev.vendor_id, dev.product_id, dev.serial_number,
                    dev.hardware_class, dev.hardware_class,
                    dev.firmware_version, dev.driver_version,
                    dev.ip_address, dev.mac_address,
                    new_last,
                    dev.identity_confidence,
                    dev.monitoring_source, json.dumps(dev.metadata, sort_keys=True),
                    dev.device_uuid, cur["last_observed"], cur["connected"],
                ),
            )
            if upd.rowcount != 1:
                return False, was_connected, str(cur["approval_status"])
            if not was_connected:
                self.sessions.open_session(
                    dev.device_uuid,
                    self.endpoint_id,
                    connected_at=now,
                    source=dev.monitoring_source,
                    certainty=Certainty.VERIFIED_FACT.value,
                    conn=conn,
                )
            return True, was_connected, str(cur["approval_status"])

    def _apply_absent_disconnect(self, dev_uuid: str, now: str) -> Optional[float]:
        """Atomically mark absent device disconnected and close ONLY its matching open session (F17).

        Uses BEGIN IMMEDIATE + conditional WHERE checking exact connected=1 & last_observed.
        Returns closed duration seconds if a transition occurred, else None (never modifies newer state).
        """
        with self.db.transaction() as conn:
            cur = conn.execute(
                "SELECT connected, last_observed FROM hardware_devices WHERE device_uuid = ?",
                (dev_uuid,),
            ).fetchone()
            if cur is None or not bool(cur["connected"]):
                return None
            # Reject stale or equal-timestamp absent scans so they never overwrite a concurrent/newer arrival
            cur_last = cur["last_observed"]
            if is_older_timestamp(now, cur_last):
                return None
            scan_epoch = parse_utc_epoch(now)
            cur_epoch = parse_utc_epoch(cur_last)
            if scan_epoch is not None and cur_epoch is not None and scan_epoch == cur_epoch:
                return None
            open_sess = self.sessions.active_session(dev_uuid, conn=conn)
            if open_sess and is_older_timestamp(now, open_sess["connected_at"]):
                return None
            upd = conn.execute(
                "UPDATE hardware_devices SET connected = 0, last_observed = ? WHERE device_uuid = ? AND connected = 1 AND last_observed = ?",
                (now, dev_uuid, cur_last),
            )
            if upd.rowcount != 1:
                return None
            if open_sess is None:
                return 0.0
            dur = self.sessions.close_session(
                dev_uuid,
                disconnected_at=now,
                expected_session_uuid=str(open_sess["session_uuid"]),
                conn=conn,
            )
            if dur is None:
                raise RuntimeError(f"Expected open session {open_sess['session_uuid']} could not be closed for {dev_uuid}")
            return dur

    def _update_device(self, dev: DeviceRecord, now: str) -> bool:
        """Backward-compatible wrapper around `_apply_positive_transition`."""
        applied, _was_connected, _approval = self._apply_positive_transition(dev, now)
        return applied

    def _record_observation(self, dev: DeviceRecord, now: str, snap_hash: str, connected: bool) -> None:
        self.db.execute(
            """
            INSERT INTO hardware_observations
                (device_uuid, endpoint_id, observed_at, snapshot_hash, connected, source, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (dev.device_uuid, dev.endpoint_id, now, snap_hash, 1 if connected else 0, dev.monitoring_source, json.dumps(dev.to_dict(), default=str)),
        )

    def _record_identifiers(self, dev: DeviceRecord, now: str) -> None:
        pairs = [
            ("fingerprint", compute_device_fingerprint(dev), dev.identity_confidence),
            ("serial_number", dev.serial_number, 0.9),
            ("instance_id", dev.instance_id, 0.7),
            ("mac_address", dev.mac_address, 0.85),
        ]
        if dev.vendor_id and dev.product_id:
            pairs.append(("vid_pid", f"{dev.vendor_id}:{dev.product_id}", 0.6))
        for id_type, val, conf in pairs:
            if not val:
                continue
            self.db.execute(
                """
                INSERT INTO device_identifiers
                    (device_uuid, identifier_type, identifier_value, confidence, source, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (dev.device_uuid, id_type, val, conf, dev.monitoring_source, now),
            )

    def _open_session(self, device_uuid: str, now: str, source: str) -> str:
        return self.sessions.open_session(
            device_uuid, self.endpoint_id, connected_at=now, source=source, certainty=Certainty.VERIFIED_FACT.value
        )

    def _close_session(self, device_uuid: str, now: str) -> Optional[float]:
        return self.sessions.close_session(device_uuid, disconnected_at=now)

    def _emit_event(
        self,
        ev_type: str,
        device: DeviceRecord,
        summary: str,
        severity: str,
        details: dict[str, Any],
        timestamp: str,
    ) -> ObservationEvent:
        ev = ObservationEvent(
            event_type=ev_type,
            endpoint_id=self.endpoint_id,
            device_uuid=device.device_uuid,
            asset_name=device.name,
            timestamp=timestamp,
            certainty=Certainty.VERIFIED_FACT.value,
            source=device.monitoring_source,
            severity=severity,
            summary=summary,
            details=details,
            dedup_key=f"{ev_type}:{device.device_uuid}:{timestamp[:16]}",
        )
        self.db.append_event(
            ev.event_uuid, ev.event_type, ev.endpoint_id, ev.summary,
            device_uuid=ev.device_uuid, asset_name=ev.asset_name,
            timestamp=ev.timestamp, certainty=ev.certainty, source=ev.source,
            severity=ev.severity, details=ev.details, dedup_key=ev.dedup_key,
        )
        return ev
