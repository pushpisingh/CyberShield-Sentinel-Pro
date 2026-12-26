"""Hybrid event-driven + periodic reconciliation monitoring agent (GUI-independent)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import threading
import uuid
from typing import Any, Optional

import psutil

from cybershield.collectors import BaseHardwareCollector, create_platform_collector
from cybershield.core.config import AppConfig
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.database.consistency import ensure_event_session_links_table, record_event_session_link
from cybershield.hardware.device_cache import DeviceCache
from cybershield.hardware.event_dispatcher import HardwareEventDispatcher, RawDeviceNotification
from cybershield.hardware.event_origin import (
    classify_event_origin,
    is_older_timestamp,
    is_physical_native_origin,
    parse_utc_epoch,
    resolve_acceptance_category,
)
from cybershield.hardware.identity import is_reliable_usb_serial, normalize_instance_id, resolve_canonical_device_uuid
from cybershield.hardware.inventory import HardwareInventoryEngine
from cybershield.hardware.reconciliation import ReconciliationCoordinator
from cybershield.hardware.session_manager import SessionManager
from cybershield.hardware.two_stage_pipeline import TwoStageEventPipeline, parse_preliminary_path
from cybershield.integrity.firmware_verification import FirmwareVerificationEngine
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.network.inventory import NetworkInventoryEngine
from cybershield.services.notifications import NotificationManager

logger = logging.getLogger("cybershield.agent")


class MonitoringAgent:
    """Lightweight background agent integrating native OS listeners, state-aware dispatcher,
    TwoStageEventPipeline, SessionManager, and periodic reconciliation recovery.
    """

    def __init__(
        self,
        cfg: AppConfig,
        db: Database,
        collector: Optional[BaseHardwareCollector] = None,
        notifications: Optional[NotificationManager] = None,
        enable_native_listener: bool = True,
        deployment_role: str = "standalone",  # standalone | portable | agent | service | managed_gui
    ) -> None:
        self.cfg = cfg
        self.db = db
        self.endpoint_id = cfg.endpoint_name or "local"
        ensure_event_session_links_table(self.db)
        self.deployment_role = deployment_role
        self.collector = collector or create_platform_collector(endpoint_id=self.endpoint_id)
        self.inventory = HardwareInventoryEngine(db, endpoint_id=self.endpoint_id)
        self.network = NetworkInventoryEngine(db)
        self.rules = RuleEngine(db)
        self.firmware = FirmwareVerificationEngine(db, stale_days=cfg.firmware_stale_days)
        self.sessions = SessionManager(db)
        self.cache = DeviceCache()
        self.notifications = notifications or NotificationManager(
            db, enabled=cfg.notifications_enabled, cooldown_sec=cfg.notification_cooldown_sec
        )
        self.reconciler = ReconciliationCoordinator(db, self.endpoint_id, self.run_once)
        self.pipeline = TwoStageEventPipeline(
            db,
            self.endpoint_id,
            rule_engine=self.rules,
            enricher=self._enrich_native_device,
            on_enriched=self._on_stage_b_enriched,
            notify_callback=self._on_pipeline_alert,
            max_queue=max(64, cfg.event_queue_maxsize),
        )
        self.dispatcher = HardwareEventDispatcher(
            maxsize=max(64, cfg.event_queue_maxsize),
            on_event=self._handle_native_notification,
            on_overflow=lambda dropped: self.reconciler.record_gap(
                "queue_overflow", f"Dispatcher dropped {dropped} event(s)."
            ),
        )
        self._native_listener: Any = None
        self._enable_native_listener = enable_native_listener
        self._native_listener_error: Optional[str] = None
        self._listener_generation: int = 0
        self._listener_instance_token: Optional[str] = None
        # receipt_id -> (listener_generation, listener_instance_token, endpoint_id)
        # ONLY issued by the registered listener callback; invalidated on start/stop/restart (F18).
        self._issued_receipts: dict[str, tuple[int, str, str]] = {}
        self._receipt_lock = threading.Lock()
        self._acceptance_controller: Any = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._scan_lock = threading.Lock()
        self._state_lock = threading.Lock()
        # path_key -> (device_uuid, session_uuid, arrival_event_uuid, observed_category)
        self._open_native_sessions: dict[str, tuple[str, str, str, Optional[str]]] = {}
        # RC12: Physical USB device lifecycle groups linking parent USB# + child USBSTOR# sharing a reliable serial
        self._usb_groups: dict[str, dict[str, Any]] = {}
        self._iface_to_group: dict[str, str] = {}
        self._proc = psutil.Process(os.getpid())
        self.running = False
        self.last_scan_at: Optional[str] = None
        self.last_native_event_at: Optional[str] = None
        self.last_policy_eval_at: Optional[str] = None
        self.last_persisted_event_at: Optional[str] = None
        self.native_event_count: int = 0
        self.listener_start_attempts: int = 0
        self.is_first_scan = True

    def attach_acceptance_controller(self, controller: Any) -> None:
        self._acceptance_controller = controller

    def _on_pipeline_alert(self, alert_dict: dict[str, Any]) -> None:
        sev = str(alert_dict.get("severity") or "Medium")
        if sev in ("Low", "Medium", "High", "Critical"):
            self.notifications.notify(
                title=f"{sev.upper()}: {alert_dict.get('title', 'Hardware Alert')}",
                body=f"{alert_dict.get('asset_name', '')} — {alert_dict.get('description', '')}",
                severity=sev,
                alert_uuid=alert_dict.get("alert_uuid"),
                endpoint_id=self.endpoint_id,
                send_os_toast=(sev in ("High", "Critical")),
            )

    def _log_acceptance_diag(self, event: str, **fields: Any) -> None:
        """Write privacy-preserving JSONL acceptance diagnostic (hashes identifiers, never logs secrets)."""
        if self._acceptance_controller is None:
            return
        try:
            log_dir = self.cfg.data_path / "logs"
            if not getattr(self, "_diag_dir_ready", False):
                log_dir.mkdir(parents=True, exist_ok=True)
                self._diag_dir_ready = True
            entry: dict[str, Any] = {"timestamp": utc_now_iso(), "event": event}
            for k, v in fields.items():
                if k == "device_key" and v:
                    entry["device_key_hash"] = hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:12]
                else:
                    entry[k] = v
            with (log_dir / "acceptance_diagnostics.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except Exception:
            pass

    def _query_windows_pnp_metadata(
        self,
        instance_id: Optional[str],
        serial_hint: Optional[str],
        vid: Optional[str],
        pid: Optional[str],
    ) -> Optional[dict[str, Any]]:
        """Read-only targeted Windows WMI/PnP lookup (called ONLY in Stage B background thread, never OS callback)."""
        if platform.system().lower() != "windows" or not self._enable_native_listener:
            return None
        needle = ""
        if serial_hint and len(serial_hint) >= 4:
            needle = serial_hint.replace("'", "").replace("%", "")
        elif vid and pid:
            needle = f"VID_{vid}&PID_{pid}"
        elif instance_id and "USBSTOR" in instance_id.upper():
            needle = "USBSTOR"
        if not needle:
            return None

        def _exec_wmi_query() -> Optional[dict[str, Any]]:
            import win32com.client  # type: ignore
            wmi = win32com.client.GetObject("winmgmts:\\\\.\\root\\cimv2")
            q = f"SELECT Name, Manufacturer, PNPClass, Service, DeviceID, Description FROM Win32_PnPEntity WHERE DeviceID LIKE '%{needle}%'"
            rows = wmi.ExecQuery(q)
            best_cls = "unknown"
            best_name = None
            best_mfg = None
            for row in rows:
                pnp_cls = str(getattr(row, "PNPClass", "") or "").strip().lower()
                svc = str(getattr(row, "Service", "") or "").strip().lower()
                nm = str(getattr(row, "Name", "") or "").strip()
                dev_id = str(getattr(row, "DeviceID", "") or "").upper()
                mfg = str(getattr(row, "Manufacturer", "") or "").strip() or None
                low_nm = nm.lower()
                if pnp_cls == "cdrom" or "cdrom" in svc or "dvd" in low_nm:
                    return {"name": nm or "Optical Drive", "manufacturer": mfg, "hardware_class": "optical_drive", "identity_source": "windows_wmi_targeted", "device_id": dev_id}
                if pnp_cls == "diskdrive" or svc in ("disk", "usbstor") or dev_id.startswith("USBSTOR\\"):
                    cls = "usb_storage"
                    if "card reader" in low_nm:
                        cls = "usb_card_reader"
                    return {"name": nm or "USB Storage Device", "manufacturer": mfg, "hardware_class": cls, "bus_type": "USB", "identity_source": "windows_wmi_targeted", "device_id": dev_id}
                if pnp_cls in ("camera", "image") or "webcam" in low_nm or "camera" in low_nm:
                    best_cls, best_name, best_mfg = "webcam", nm, mfg
                elif pnp_cls == "keyboard" or "keyboard" in low_nm:
                    best_cls, best_name, best_mfg = "usb_keyboard", nm, mfg
                elif pnp_cls == "mouse" or "mouse" in low_nm:
                    best_cls, best_name, best_mfg = "usb_mouse", nm, mfg
                elif pnp_cls == "bluetooth":
                    best_cls, best_name, best_mfg = "usb_bluetooth", nm, mfg
                elif pnp_cls == "net":
                    best_cls, best_name, best_mfg = "usb_network", nm, mfg
                elif best_cls == "unknown" and nm:
                    best_name, best_mfg = nm, mfg
            if best_cls != "unknown":
                return {"name": best_name, "manufacturer": best_mfg, "hardware_class": best_cls, "identity_source": "windows_wmi_targeted"}
            return None

        co_init = False
        try:
            import pythoncom  # type: ignore
            pythoncom.CoInitialize()
            co_init = True
            return _exec_wmi_query()
        except Exception:
            return None
        finally:
            if co_init:
                try:
                    import gc
                    import pythoncom  # type: ignore
                    gc.collect()
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    def _enrich_native_device(
        self, notif: RawDeviceNotification, prelim: dict[str, Optional[str]]
    ) -> Optional[dict[str, Any]]:
        """Stage B enrichment: DeviceCache (instance & serial) -> DB row -> targeted read-only WMI."""
        inst = notif.instance_id or ""
        det = notif.details or {}
        parent_ser = str(det.get("parent_serial_hint") or prelim.get("serial_hint") or "").strip()
        cached = self.cache.get_by_instance(inst) if inst else None
        if not cached and parent_ser:
            cached = self.cache.get_by_serial(parent_ser)
        if cached:
            return {
                "name": cached.name,
                "manufacturer": cached.manufacturer,
                "model": cached.model,
                "hardware_class": cached.hardware_class,
                "serial_number": cached.serial_number,
                "bus_type": cached.bus_type,
                "identity_source": "device_cache",
            }
        if parent_ser and len(parent_ser) >= 4:
            row = self.db.fetch_one(
                "SELECT name, manufacturer, model, hardware_class, serial_number, bus_type FROM hardware_devices "
                "WHERE endpoint_id = ? AND UPPER(serial_number) = ? AND hardware_class NOT IN ('unknown', 'usb_device') LIMIT 1",
                (self.endpoint_id, parent_ser.upper()),
            )
            if row:
                return {
                    "name": row["name"],
                    "manufacturer": row["manufacturer"],
                    "model": row["model"],
                    "hardware_class": row["hardware_class"],
                    "serial_number": row["serial_number"],
                    "bus_type": row["bus_type"],
                    "identity_source": "database_serial_correlation",
                }
        # Targeted read-only Windows PnP/WMI query on cache miss (only in Stage B worker thread!)
        if det.get("enumerator") == "USBSTOR" and det.get("device_type") == "disk":
            ven = str(det.get("vendor") or "").strip()
            prod = str(det.get("product") or "").strip()
            return {
                "name": notif.device_name or f"{ven} {prod}".strip() or "USB Storage Device",
                "manufacturer": ven or None,
                "model": prod or None,
                "hardware_class": "usb_storage",
                "serial_number": parent_ser or None,
                "bus_type": "USB",
                "identity_source": "windows_interface_path",
            }
        wmi_info = self._query_windows_pnp_metadata(
            inst, parent_ser or None, prelim.get("vendor_id") or det.get("vid"), prelim.get("product_id") or det.get("pid")
        )
        if wmi_info:
            return wmi_info
        # Honest partial observation when device is not yet in cache
        if prelim.get("vendor_id") or prelim.get("serial_hint"):
            return {
                "vendor_id": prelim.get("vendor_id"),
                "product_id": prelim.get("product_id"),
                "serial_hint": prelim.get("serial_hint"),
                "identity_source": "preliminary_device_path",
            }
        return None

    def _on_stage_b_enriched(self, event_uuid: str, notif: RawDeviceNotification, extra: dict[str, Any]) -> None:
        """Promote any CLASSIFICATION_PENDING acceptance arrival once Stage B resolves independent evidence."""
        ctrl = self._acceptance_controller
        if ctrl is None:
            return
        hw_cls = str(extra.get("hardware_class") or "").strip()
        src = str(extra.get("identity_source") or "stage_b_enrichment")
        name = extra.get("name")
        self._log_acceptance_diag("enrichment_complete", event_uuid=event_uuid, observed_class=hw_cls or None, classification_source=src)
        if not hw_cls or hw_cls in ("unknown", "usb_device"):
            return
        pend = ctrl.has_pending_classification() if hasattr(ctrl, "has_pending_classification") else None
        if not pend:
            return
        p_ser = str(pend.get("serial_hint") or "").strip().upper()
        n_ser = str((notif.details or {}).get("parent_serial_hint") or extra.get("serial_number") or "").strip().upper()
        same_ev = pend.get("event_uuid") == event_uuid
        same_ser = bool(p_ser and n_ser and p_ser == n_ser)
        if not (same_ev or same_ser):
            return
        cat = resolve_acceptance_category(notif, hw_cls)
        if cat:
            # RC12: Persist verified category & friendly name onto the active physical USB group so removal preserves it
            with self._state_lock:
                for grp in self._usb_groups.values():
                    if grp.get("arrival_event_uuid") == pend.get("event_uuid") or grp.get("arrival_event_uuid") == event_uuid or (p_ser and grp.get("serial") == p_ser):
                        grp["observed_category"] = cat
                        grp["classification_source"] = src
                        grp["classification_confidence"] = 0.90
                        if name and not str(name).startswith("\\\\?\\"):
                            grp["device_name"] = name
                for k, v in list(self._open_native_sessions.items()):
                    if v[2] == pend.get("event_uuid"):
                        self._open_native_sessions[k] = (v[0], v[1], v[2], cat)
            if name and not str(name).startswith("\\\\?\\"):
                ctrl.last_detected_device_name = name
            ctrl.last_classification_confidence = 0.90
            res = ctrl.resolve_pending_arrival(cat, device_name=name if (name and not str(name).startswith("\\\\?\\")) else None, classification_source=src, db=self.db)
            self._log_acceptance_diag("classification_resolved", classification_source=src, observed_class=hw_cls, decision=str(res.get("classification_status")))

    def _ensure_endpoint_row(self) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO endpoints (endpoint_id, hostname, created_at) VALUES (?, ?, ?)",
            (self.endpoint_id, self.endpoint_id, utc_now_iso()),
        )

    def _path_key(self, notif: RawDeviceNotification) -> str:
        inst = (notif.instance_id or "").strip().upper()
        if inst:
            return f"INST:{inst}"
        return f"FALLBACK:{(notif.bus_type or '').upper()}:{(notif.device_name or '').strip().upper()}"

    def _make_listener_callback(self, generation: int, token: str):
        """Return callback bound to a specific listener generation & instance token (F18)."""
        def _callback(notif: RawDeviceNotification) -> None:
            self._on_listener_event(notif, generation=generation, token=token)
        return _callback

    def _on_listener_event(self, notif: RawDeviceNotification, *, generation: int, token: str) -> bool:
        """Accept observation from the registered native collector callback and attach a one-time receipt."""
        with self._receipt_lock:
            if (
                not self._enable_native_listener
                or self._native_listener is None
                or generation != self._listener_generation
                or token != self._listener_instance_token
                or getattr(self._native_listener, "status", "") != "running"
            ):
                return False
            receipt_id = str(uuid.uuid4())
            if len(self._issued_receipts) >= 4096:
                oldest = next(iter(self._issued_receipts))
                self._issued_receipts.pop(oldest, None)
            self._issued_receipts[receipt_id] = (generation, token, self.endpoint_id)
        notif.receipt_id = receipt_id
        return self.dispatcher.submit(notif)

    def _consume_listener_receipt(self, notif: RawDeviceNotification) -> bool:
        """Verify and consume one-time receipt issued by the currently active listener generation."""
        rid = getattr(notif, "receipt_id", None)
        if not rid:
            return False
        with self._receipt_lock:
            meta = self._issued_receipts.pop(str(rid), None)
            if meta is None:
                return False
            gen, tok, ep = meta
            return (
                bool(self._enable_native_listener)
                and self._native_listener is not None
                and getattr(self._native_listener, "status", "") == "running"
                and gen == self._listener_generation
                and tok == self._listener_instance_token
                and ep == self.endpoint_id
            )

    def _ensure_preliminary_device(
        self,
        notif: RawDeviceNotification,
        prelim: dict[str, Optional[str]],
        *,
        conn: Any = None,
    ) -> tuple[str, bool]:
        """Resolve or insert canonical preliminary hardware_devices row.

        Returns `(device_uuid, applied_state)`. If a newer or malformed timestamp
        cannot supersede the DB row (F8), `applied_state` is False and live state is NOT mutated.
        """
        self._ensure_endpoint_row()
        from cybershield.hardware.classification import friendly_device_name
        inst = (notif.instance_id or "").strip()
        inst_up = inst.upper()
        det = notif.details or {}
        enum_up = str(det.get("enumerator") or "").upper()
        if enum_up == "HID" or inst_up.startswith("\\\\?\\HID#") or inst_up.startswith("HID\\"):
            hw_class = "hid_interface"
            eff_bus = "HID"
        elif enum_up == "USBSTOR" or "USBSTOR" in inst_up:
            hw_class = "optical_drive" if det.get("is_optical") else "usb_storage"
            eff_bus = "USB"
        elif prelim.get("vendor_id") or (notif.bus_type or "").upper() == "USB":
            hw_class = "usb_device"
            eff_bus = "USB"
        else:
            hw_class = "unknown"
            eff_bus = notif.bus_type or "unknown"
        ts = notif.timestamp or utc_now_iso()
        obs_epoch = parse_utc_epoch(ts)

        def _do(c: Any) -> tuple[str, bool]:
            dev_uuid, matched = resolve_canonical_device_uuid(
                self.db,
                self.endpoint_id,
                instance_id=inst or None,
                serial_number=prelim.get("serial_hint"),
                vendor_id=prelim.get("vendor_id"),
                product_id=prelim.get("product_id"),
                hardware_class=hw_class,
                name=notif.device_name or "",
            )
            if matched:
                cur = c.execute(
                    "SELECT connected, last_observed FROM hardware_devices WHERE device_uuid = ?",
                    (dev_uuid,),
                ).fetchone()
                # F8: Delayed or malformed arrival older than last committed transition MUST NOT reconnect or reopen!
                if cur is not None and is_older_timestamp(ts, cur["last_observed"]):
                    return dev_uuid, False
                cur_last = cur["last_observed"] if cur is not None else None
                cur_epoch = parse_utc_epoch(cur_last)
                new_last = ts if (cur_epoch is None or (obs_epoch is not None and obs_epoch >= cur_epoch)) else cur_last
                upd = c.execute(
                    "UPDATE hardware_devices SET connected = 1, last_observed = ? WHERE device_uuid = ? AND last_observed = ?",
                    (new_last, dev_uuid, cur_last),
                )
                return dev_uuid, upd.rowcount == 1

            name = friendly_device_name(notif.device_name, inst, hw_class)
            conf = 0.7 if prelim.get("serial_hint") else (0.45 if prelim.get("vendor_id") else 0.25)
            c.execute(
                """
                INSERT INTO hardware_devices (
                    device_uuid, endpoint_id, name, vendor_id, product_id, serial_number, instance_id,
                    hardware_class, bus_type, first_observed, last_observed, connected,
                    approval_status, integrity_status, identity_confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'unreviewed', 'preliminary', ?)
                """,
                (
                    dev_uuid, self.endpoint_id, name, prelim.get("vendor_id"), prelim.get("product_id"),
                    prelim.get("serial_hint"), inst or dev_uuid, hw_class,
                    eff_bus,
                    ts, ts, conf,
                ),
            )
            return dev_uuid, True

        if conn is not None:
            return _do(conn)
        with self.db.transaction() as tx:
            return _do(tx)

    def monitoring_status(self) -> dict[str, Any]:
        """Honest runtime status distinguishing registered vs verified-by-event vs reconciliation-only."""
        if not self.running and self._native_listener is None:
            state = "monitoring_stopped"
        elif not self._enable_native_listener:
            state = "native_monitoring_disabled_by_admin"
        elif self._native_listener is not None and getattr(self._native_listener, "status", "") == "running":
            if self.native_event_count > 0:
                state = "native_monitoring_active"
            else:
                state = "native_monitoring_registered_waiting_first_event"
        elif self._native_listener_error:
            state = "running_reconciliation_only"
        else:
            state = "monitoring_degraded"
        return {
            "state": state,
            "deployment_role": self.deployment_role,
            "native_listener_enabled": self._enable_native_listener,
            "native_listener_error": self._native_listener_error,
            "listener_start_attempts": self.listener_start_attempts,
            "native_event_count": self.native_event_count,
            "last_native_event_at": self.last_native_event_at,
            "last_reconciliation_at": self.last_scan_at,
            "last_policy_eval_at": self.last_policy_eval_at,
            "last_persisted_event_at": self.last_persisted_event_at,
            "pending_enrichments": self.pipeline.metrics()["queue_depth"],
            "dropped_notifications": self.dispatcher.dropped_count,
            "deduplicated_notifications": self.dispatcher.deduplicated_count,
            "open_native_sessions": len(self._open_native_sessions),
        }

    def run_once(self) -> dict[str, Any]:
        """Execute one complete read-only hardware, neighbor, firmware, and rule evaluation cycle."""
        with self._scan_lock:
            self._ensure_endpoint_row()
            collection = self.collector.collect()
            for dev in collection.devices:
                self.cache.put(dev)

            events = self.inventory.reconcile(collection, is_initial_scan=self.is_first_scan)
            self.is_first_scan = False
            net_count = self.network.record_observations(collection.network_neighbors)
            fw_count = self.firmware.sync_firmware_inventory_from_devices()

            alerts_created = 0
            for ev in events:
                fired = self.rules.evaluate_event(ev, create_alerts=True)
                self.last_policy_eval_at = utc_now_iso()
                alerts_created += len(fired)
                for al in fired:
                    if al.severity in ("High", "Critical"):
                        self.notifications.notify(
                            title=f"{al.severity.upper()}: {al.title}",
                            body=f"{al.asset_name} — {al.description}",
                            severity=al.severity,
                            alert_uuid=al.alert_uuid,
                            endpoint_id=al.endpoint_id,
                            send_os_toast=True,
                        )

            self.last_scan_at = utc_now_iso()
            # RC11: Re-evaluate any CLASSIFICATION_PENDING acceptance arrival now that inventory cache is refreshed!
            ctrl = self._acceptance_controller
            pend = ctrl.has_pending_classification() if (ctrl is not None and hasattr(ctrl, "has_pending_classification")) else None
            if pend:
                p_key = pend.get("device_key") or ""
                p_ser = str(pend.get("serial_hint") or "").strip()
                c_dev = self.cache.get_by_instance(p_key) if p_key else None
                if not c_dev and p_ser:
                    c_dev = self.cache.get_by_serial(p_ser)
                if c_dev and c_dev.hardware_class not in ("unknown", "usb_device"):
                    fake_n = RawDeviceNotification(action="arrival", instance_id=c_dev.instance_id or p_key, device_name=c_dev.name, bus_type=c_dev.bus_type)
                    cat = resolve_acceptance_category(fake_n, c_dev.hardware_class)
                    if cat:
                        ctrl.resolve_pending_arrival(cat, device_name=c_dev.name, classification_source="inventory_scan", db=self.db)
                        self._log_acceptance_diag("classification_resolved", classification_source="inventory_scan", observed_class=c_dev.hardware_class, observed_category=cat)
                    else:
                        ctrl.resolve_pending_arrival(None)
                else:
                    ctrl.resolve_pending_arrival(None)
            active = list(collection.active_sources)
            if self._native_listener is not None and getattr(self._native_listener, "status", "") == "running":
                active.append(getattr(self._native_listener, "name", "native_listener"))
            self._record_health(active, list(collection.unavailable_sources.keys()))
            return {
                "devices": len(collection.devices),
                "neighbors": net_count,
                "firmware_synced": fw_count,
                "events": len(events),
                "alerts": alerts_created,
                "active_sources": active,
                "unavailable_sources": collection.unavailable_sources,
                "timestamp": self.last_scan_at,
            }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self.running = True
        self.reconciler.handle_startup_recovery(max_expected_gap_sec=max(300.0, self.cfg.inventory_poll_interval_sec * 10))
        self.pipeline.start()
        self.dispatcher.start()
        # Register native listener BEFORE initial inventory reconciliation so hot-plug events aren't missed
        if self._enable_native_listener:
            self._start_native_listener()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="cybershield-agent")
        self._thread.start()

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        with self._receipt_lock:
            self._listener_generation += 1
            self._listener_instance_token = None
            self._issued_receipts.clear()
        if self._native_listener is not None:
            try:
                self._native_listener.stop()
            except Exception:
                pass
            self._native_listener = None
        self.dispatcher.stop()
        self.pipeline.stop()
        if self._thread:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _start_native_listener(self) -> None:
        self.listener_start_attempts += 1
        sys_name = platform.system().lower()
        with self._receipt_lock:
            self._listener_generation += 1
            gen = self._listener_generation
            tok = str(uuid.uuid4())
            self._listener_instance_token = tok
            self._issued_receipts.clear()
        cb = self._make_listener_callback(gen, tok)
        try:
            if sys_name == "windows":
                from cybershield.collectors.windows.device_listener import WindowsDeviceListener
                self._native_listener = WindowsDeviceListener(callback=cb)
                self._native_listener.start()
            elif sys_name == "linux":
                from cybershield.collectors.linux.device_listener import LinuxDeviceListener
                self._native_listener = LinuxDeviceListener(callback=cb)
                self._native_listener.start()
            else:
                self._native_listener_error = f"Unsupported platform for native listener: {sys_name}"
        except Exception as exc:
            with self._receipt_lock:
                self._listener_instance_token = None
                self._issued_receipts.clear()
            self._native_listener = None
            self._native_listener_error = str(exc)
            logger.warning("Native listener unavailable (%s); periodic reconciliation remains active.", exc)
            self.reconciler.record_gap("collector_error", f"Native listener init failed: {exc}")

    def _handle_native_notification(self, notif: RawDeviceNotification) -> None:
        if notif.action == "suspend":
            self.reconciler.handle_suspend()
            return
        if notif.action == "resume":
            self.reconciler.handle_resume()
            return
        if notif.action == "collector_error":
            self.reconciler.record_gap("collector_error", str(notif.details.get("error", "Native listener error")))
            return

        now_iso = notif.timestamp or utc_now_iso()
        self.native_event_count += 1
        self.last_native_event_at = now_iso
        prelim = parse_preliminary_path(notif.instance_id or notif.device_name)
        pkey = self._path_key(notif)

        # Always pass through TwoStageEventPipeline (immutable Stage A + rule eval + alerts + async Stage B)
        stage_a = self.pipeline.handle_notification(notif)
        if stage_a.get("persisted"):
            self.last_persisted_event_at = now_iso
        if self.pipeline.rules is not None and notif.action in ("arrival", "change", "collector_error"):
            self.last_policy_eval_at = now_iso

        # Consume registered-listener receipt ONCE (F18): a global running flag or direct call NEVER passes!
        receipt_verified = self._consume_listener_receipt(notif)

        # RC11/RC12: Generic DBT_DEVNODES_CHANGED & logical volume broadcasts stay in security_events & logs,
        # NEVER open duplicate physical sessions or enter the acceptance state machine.
        det = notif.details or {}
        if notif.action == "change" or det.get("generic_bus_change"):
            self._log_acceptance_diag("generic_change_skipped", raw_path_length=len(notif.instance_id or ""), action=notif.action)
            return
        if det.get("volume_event") or (notif.bus_type or "").upper() == "VOLUME":
            self._log_acceptance_diag("volume_event_ignored", action=notif.action, drives=det.get("drive_letters"))
            return

        session_closed = False
        dev_uuid_obs: Optional[str] = None
        sess_uuid_obs: Optional[str] = None
        session_observed_cat: Optional[str] = None
        stale_ignored = False
        cached_dev = self.cache.get_by_instance(notif.instance_id) if notif.instance_id else None
        parent_ser = str(det.get("parent_serial_hint") or prelim.get("serial_hint") or "").strip()
        if "&" in parent_ser and str(det.get("enumerator") or "").upper() == "USBSTOR":
            parent_ser = parent_ser.rsplit("&", 1)[0].strip()
        if not cached_dev and is_reliable_usb_serial(parent_ser):
            cached_dev = self.cache.get_by_serial(parent_ser)
        cache_hit = cached_dev is not None
        cls_source = "device_cache" if cache_hit else ("windows_interface_path" if det.get("enumerator") == "USBSTOR" else "notification_metadata")
        observed_cat = resolve_acceptance_category(notif, cached_dev.hardware_class if cached_dev else None)
        enum_upper = str(det.get("enumerator") or "").upper()
        is_usb_storage_iface = enum_upper in ("USB", "USBSTOR")
        usb_group_key: Optional[str] = (
            f"USB_SERIAL:{parent_ser.upper()}"
            if (is_usb_storage_iface and is_reliable_usb_serial(parent_ser))
            else None
        )
        friendly_name = (
            notif.device_name
            if (notif.device_name and not str(notif.device_name).startswith("\\\\?\\"))
            else (cached_dev.name if (cached_dev and cached_dev.name and not str(cached_dev.name).startswith("\\\\?\\")) else notif.device_name)
        )
        self._log_acceptance_diag(
            "native_received",
            action=notif.action,
            raw_path_length=len(notif.instance_id or ""),
            device_key=normalize_instance_id(notif.instance_id),
            cache_hit=cache_hit,
            observed_class=cached_dev.hardware_class if cached_dev else None,
            classification_source=cls_source,
            observed_category=observed_cat,
        )

        # RC12: Unify parent USB# + child USBSTOR# interfaces sharing a reliable serial into ONE physical lifecycle!
        group_second_arrival = False
        group_peer_still_open = False
        group_device_key: Optional[str] = None
        group_cls_source: Optional[str] = None
        group_friendly_name: Optional[str] = friendly_name
        group_confidence: Optional[float] = 0.90 if observed_cat else (0.50 if prelim.get("vendor_id") else None)

        if notif.action in ("arrival", "bind"):
            existing_grp = None
            if usb_group_key:
                with self._state_lock:
                    existing_grp = self._usb_groups.get(usb_group_key)
                    if existing_grp is not None:
                        existing_grp["open_interfaces"].add(pkey)
                        self._iface_to_group[pkey] = usb_group_key
                        if observed_cat and not existing_grp.get("observed_category"):
                            existing_grp["observed_category"] = observed_cat
                            existing_grp["classification_source"] = cls_source
                            existing_grp["classification_confidence"] = 0.92
                        if friendly_name and not str(friendly_name).startswith("\\\\?\\"):
                            existing_grp["device_name"] = friendly_name
                        group_second_arrival = True
                        dev_uuid_obs = existing_grp["canonical_device_uuid"]
                        sess_uuid_obs = existing_grp["canonical_session_uuid"]
                        group_device_key = existing_grp["canonical_device_key"]
                        group_cls_source = existing_grp.get("classification_source") or cls_source
                        group_friendly_name = existing_grp.get("device_name") or friendly_name
                        group_confidence = existing_grp.get("classification_confidence") or group_confidence
                        session_observed_cat = existing_grp.get("observed_category")

            if existing_grp is None:
                with self.db.transaction() as tx:
                    dev_uuid_obs, applied = self._ensure_preliminary_device(notif, prelim, conn=tx)
                    if applied:
                        sess_uuid_obs = self.sessions.open_session(
                            dev_uuid_obs,
                            self.endpoint_id,
                            connected_at=now_iso,
                            source=notif.source,
                            device_name=friendly_name or notif.device_name or prelim.get("serial_hint") or notif.instance_id or "Unknown Device",
                            device_category="usb_storage" if observed_cat == "USB flash drive" else ("usb_device" if prelim.get("vendor_id") else "unknown"),
                            physical_port=str(notif.details.get("physical_port") or "") or None,
                            approval_status="unreviewed",
                            conn=tx,
                        )
                        if stage_a.get("persisted"):
                            record_event_session_link(
                                self.db,
                                stage_a["event_uuid"],
                                dev_uuid_obs,
                                sess_uuid_obs,
                                self.endpoint_id,
                                notif.action,
                                conn=tx,
                            )
                        norm_canon_key = normalize_instance_id(notif.instance_id) or dev_uuid_obs
                        with self._state_lock:
                            self._open_native_sessions[pkey] = (dev_uuid_obs, sess_uuid_obs, stage_a["event_uuid"], observed_cat)
                            if usb_group_key:
                                self._usb_groups[usb_group_key] = {
                                    "serial": parent_ser.upper(),
                                    "canonical_pkey": pkey,
                                    "canonical_device_uuid": dev_uuid_obs,
                                    "canonical_session_uuid": sess_uuid_obs,
                                    "canonical_device_key": norm_canon_key,
                                    "arrival_event_uuid": stage_a["event_uuid"],
                                    "observed_category": observed_cat,
                                    "classification_source": cls_source,
                                    "classification_confidence": group_confidence,
                                    "device_name": friendly_name,
                                    "open_interfaces": {pkey},
                                }
                                self._iface_to_group[pkey] = usb_group_key
                    else:
                        stale_ignored = True
            else:
                self._log_acceptance_diag("child_interface_grouped", action=notif.action, observed_category=observed_cat, classification_source=cls_source)
                # Child USBSTOR provides classification/friendly name -> promote pending parent arrival cleanly!
                ctrl = self._acceptance_controller
                if ctrl is not None and observed_cat:
                    ctrl.last_detected_device_name = group_friendly_name
                    ctrl.last_observed_category = observed_cat
                    ctrl.last_classification_source = group_cls_source
                    ctrl.last_classification_confidence = group_confidence
                    if notif.instance_id:
                        ctrl.last_detected_device_path = notif.instance_id
                    pend = ctrl.has_pending_classification() if hasattr(ctrl, "has_pending_classification") else None
                    if pend and str(pend.get("serial_hint") or "").upper() == parent_ser.upper():
                        ctrl.resolve_pending_arrival(
                            observed_cat,
                            device_name=group_friendly_name,
                            classification_source=group_cls_source,
                            db=self.db,
                        )
                        self._log_acceptance_diag("classification_resolved", classification_source=group_cls_source, observed_category=observed_cat, via="usbstor_correlation")
                # Always return after joining existing physical group so duplicate child arrival NEVER fires unexpected_action_for_state!
                return
        elif notif.action in ("removal", "unbind"):
            with self._state_lock:
                grp_key = self._iface_to_group.pop(pkey, None) or usb_group_key
                grp = self._usb_groups.get(grp_key) if grp_key else None
                if grp is not None:
                    grp["open_interfaces"].discard(pkey)
                    if grp["open_interfaces"]:
                        # Peer interface of the SAME physical USB device is still open (e.g. USBSTOR removed 80 ms before USB#).
                        group_peer_still_open = True
                    else:
                        # Last interface removed -> close the ONE canonical physical session using its preserved metadata!
                        self._usb_groups.pop(grp_key, None)
                        cand_uuid = grp["canonical_device_uuid"]
                        expected_sess = grp["canonical_session_uuid"]
                        canon_pkey = grp["canonical_pkey"]
                        group_device_key = grp["canonical_device_key"]
                        session_observed_cat = grp.get("observed_category")
                        group_cls_source = grp.get("classification_source")
                        group_friendly_name = grp.get("device_name") or friendly_name
                        group_confidence = grp.get("classification_confidence")
                else:
                    tracked = self._open_native_sessions.get(pkey)
                    cand_uuid = tracked[0] if tracked else None
                    expected_sess = tracked[1] if tracked else None
                    canon_pkey = pkey

            if group_peer_still_open:
                self._log_acceptance_diag("interface_removed_waiting_peer", action=notif.action, observed_category=observed_cat)
                return

            inst = (notif.instance_id or "").strip()
            if not cand_uuid and inst:
                canon, matched = resolve_canonical_device_uuid(self.db, self.endpoint_id, instance_id=inst)
                cand_uuid = canon if matched else None
            if cand_uuid:
                with self.db.transaction() as tx:
                    cur = tx.execute(
                        "SELECT connected, last_observed FROM hardware_devices WHERE device_uuid = ?",
                        (cand_uuid,),
                    ).fetchone()
                    # F9: Delayed or malformed removal older than current connection transition MUST NOT disconnect!
                    if cur is not None and is_older_timestamp(now_iso, cur["last_observed"]):
                        stale_ignored = True
                        dev_uuid_obs = cand_uuid
                    elif cur is not None and bool(cur["connected"]):
                        cur_last = cur["last_observed"]
                        eff_sess = expected_sess or self.sessions.active_session_uuid(cand_uuid, conn=tx)
                        upd = tx.execute(
                            "UPDATE hardware_devices SET connected = 0, last_observed = ? WHERE device_uuid = ? AND connected = 1 AND last_observed = ?",
                            (now_iso, cand_uuid, cur_last),
                        )
                        if upd.rowcount == 1:
                            dur = self.sessions.close_session(
                                cand_uuid,
                                disconnected_at=now_iso,
                                expected_session_uuid=eff_sess,
                                conn=tx,
                            )
                            dev_uuid_obs = cand_uuid
                            sess_uuid_obs = eff_sess
                            session_closed = dur is not None
                            if stage_a.get("persisted") and eff_sess:
                                record_event_session_link(
                                    self.db,
                                    stage_a["event_uuid"],
                                    cand_uuid,
                                    eff_sess,
                                    self.endpoint_id,
                                    notif.action,
                                    conn=tx,
                                )
                            if notif.instance_id:
                                self.cache.mark_removed(notif.instance_id)
                            # RC15: Also mark any legacy duplicate WMI/raw rows sharing the exact same canonical stem
                            # or reliable USB serial disconnected so External USB updates in real time without waiting for WMI.
                            from cybershield.hardware.identity import canonical_device_path_stem
                            rem_stem = canonical_device_path_stem(notif.instance_id) if notif.instance_id else ""
                            rem_ser = parent_ser.upper() if is_reliable_usb_serial(parent_ser) else ""
                            if rem_stem or rem_ser:
                                sibs = tx.execute(
                                    "SELECT device_uuid, instance_id, serial_number, hardware_class FROM hardware_devices "
                                    "WHERE endpoint_id = ? AND connected = 1 AND device_uuid != ?",
                                    (self.endpoint_id, cand_uuid),
                                ).fetchall()
                                for sib in sibs:
                                    s_inst = str(sib["instance_id"] or "")
                                    s_stem = canonical_device_path_stem(s_inst)
                                    s_ser = str(sib["serial_number"] or "").strip().upper()
                                    if "&" in s_ser and "USBSTOR" in s_inst.upper():
                                        s_ser = s_ser.rsplit("&", 1)[0].strip()
                                    stem_hit = bool(rem_stem and s_stem and rem_stem == s_stem)
                                    ser_hit = bool(
                                        rem_ser
                                        and is_usb_storage_iface
                                        and (
                                            (is_reliable_usb_serial(s_ser) and s_ser == rem_ser)
                                            or s_inst.upper().endswith(f"\\{rem_ser}")
                                            or s_inst.upper().endswith(f"\\{rem_ser}&0")
                                        )
                                    )
                                    if stem_hit or ser_hit:
                                        tx.execute(
                                            "UPDATE hardware_devices SET connected = 0, last_observed = ? WHERE device_uuid = ? AND connected = 1",
                                            (now_iso, sib["device_uuid"]),
                                        )
                                        self.sessions.close_session(sib["device_uuid"], disconnected_at=now_iso, conn=tx)
                                        self.cache.mark_removed(s_inst)
                            with self._state_lock:
                                popped = self._open_native_sessions.pop(canon_pkey, None)
                                if pkey != canon_pkey:
                                    self._open_native_sessions.pop(pkey, None)
                            if popped and not session_observed_cat:
                                session_observed_cat = popped[3]
                        else:
                            stale_ignored = True
                    else:
                        stale_ignored = True
                        dev_uuid_obs = cand_uuid

        if self._acceptance_controller is not None and not stale_ignored:
            try:
                ctrl = self._acceptance_controller
                ctrl.pending_enrichment_count = self.pipeline.metrics()["queue_depth"]
                ctrl.last_native_notification_at = now_iso
                # RC12: Ignore unrelated HID peripheral chatter during an active storage acceptance test
                if (
                    enum_upper == "HID"
                    and getattr(ctrl, "active_category", None) in ("USB flash drive", "External HDD", "External SSD", "Memory card reader")
                ):
                    self._log_acceptance_diag("unrelated_peripheral_ignored", enumerator=enum_upper, action=notif.action)
                    return

                resolved_orig = classify_event_origin(notif.source, getattr(notif, "origin", None))
                # F18/F20: ONLY a verified one-time receipt from the active registered collector callback qualifies!
                # F21: On removal, fall back ONLY to verified observed category recorded for this exact session (never selected category!).
                final_cat = observed_cat or session_observed_cat
                eff_cls_source = group_cls_source or cls_source
                eff_device_key = group_device_key or normalize_instance_id(notif.instance_id) or dev_uuid_obs
                is_phys_candidate = bool(is_physical_native_origin(notif.source, getattr(notif, "origin", None)) and receipt_verified)
                verified_before = ctrl.records[ctrl.active_category].cycles_completed if getattr(ctrl, "active_category", None) in getattr(ctrl, "records", {}) else 0

                if group_friendly_name and not str(group_friendly_name).startswith("\\\\?\\"):
                    ctrl.last_detected_device_name = group_friendly_name
                elif notif.instance_id:
                    ctrl.last_detected_device_name = notif.device_name or notif.instance_id
                if notif.instance_id:
                    ctrl.last_detected_device_path = notif.instance_id
                if final_cat:
                    ctrl.last_observed_category = final_cat
                    ctrl.last_classification_source = eff_cls_source
                    if group_confidence is not None:
                        ctrl.last_classification_confidence = group_confidence
                ctrl.last_connection_status = "connected" if notif.action in ("arrival", "bind") else "disconnected"

                # RC11/RC12: Handle removal occurring while parent arrival is still CLASSIFICATION_PENDING
                pend = ctrl.has_pending_classification() if hasattr(ctrl, "has_pending_classification") else None
                if pend and notif.action in ("removal", "unbind"):
                    p_ser = str(pend.get("serial_hint") or "").strip().upper()
                    n_ser = parent_ser.upper()
                    same_dev = (pend.get("device_key") == eff_device_key) or bool(p_ser and n_ser and p_ser == n_ser)
                    if same_dev:
                        if final_cat:
                            ctrl.resolve_pending_arrival(final_cat, device_name=group_friendly_name, classification_source=eff_cls_source, db=self.db)
                        else:
                            ctrl.expire_pending_classification("CLASSIFICATION_UNAVAILABLE")
                            self._log_acceptance_diag("classification_unavailable", reason="removed_before_enrichment")
                            return

                # RC11: Defer bare registered USB arrival lacking category metadata yet -> CLASSIFICATION_PENDING (not immediate failure!)
                is_excluded_explicit = bool(
                    det.get("is_optical")
                    or det.get("devtype") in ("partition", "usb_interface")
                    or det.get("device_type") == "cdrom"
                    or (det.get("storage_bus") in ("NVMe", "SATA"))
                )
                if (
                    notif.action in ("arrival", "bind")
                    and not final_cat
                    and not is_excluded_explicit
                    and getattr(ctrl, "active_mode", "physical") == "physical"
                    and getattr(ctrl, "awaiting_action", "") == "insert"
                    and is_phys_candidate
                    and hasattr(ctrl, "defer_pending_arrival")
                ):
                    ctrl.defer_pending_arrival(
                        event_uuid=stage_a["event_uuid"],
                        source=notif.source,
                        origin=resolved_orig.value,
                        device_uuid=dev_uuid_obs,
                        device_key=eff_device_key,
                        device_name=group_friendly_name or notif.device_name or (cached_dev.name if cached_dev else None),
                        serial_hint=parent_ser or None,
                        session_uuid=sess_uuid_obs,
                        db_write_ms=stage_a.get("callback_ms"),
                        is_physical=True,
                        listener_verified=True,
                        persisted=bool(stage_a.get("persisted")),
                        timestamp=now_iso,
                    )
                    self._log_acceptance_diag("classification_pending", event_uuid=stage_a["event_uuid"], raw_path_length=len(notif.instance_id or ""), device_key=eff_device_key)
                    return

                res = ctrl.record_observation(
                    notif.action,
                    event_uuid=stage_a["event_uuid"],
                    source=notif.source,
                    origin=resolved_orig.value,
                    category=final_cat,
                    device_uuid=dev_uuid_obs,
                    device_key=eff_device_key,
                    session_uuid=sess_uuid_obs,
                    db_write_ms=stage_a.get("callback_ms"),
                    session_closed=session_closed,
                    is_physical=is_phys_candidate if is_phys_candidate else None,
                    listener_verified=receipt_verified,
                    persisted=bool(stage_a.get("persisted")),
                    db=self.db,
                )
                verified_after = ctrl.records[ctrl.active_category].cycles_completed if getattr(ctrl, "active_category", None) in getattr(ctrl, "records", {}) else 0
                self._log_acceptance_diag(
                    "acceptance_decision",
                    action=notif.action,
                    accepted=res.get("accepted"),
                    rejection_reason=res.get("reason"),
                    verified_before=verified_before,
                    verified_after=verified_after,
                    classification_source=cls_source,
                    observed_category=final_cat,
                )
            except Exception as exc:
                logger.warning("Acceptance controller observation failed: %s", exc)

    def _loop(self) -> None:
        interval = max(10, int(self.cfg.inventory_poll_interval_sec))
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                logger.exception("Agent scan cycle failed: %s", exc)
                self.reconciler.record_gap("coverage_gap", f"Monitoring cycle failed: {exc}")
            self._stop_event.wait(interval)

    def _record_health(self, active: list[str], unavailable: list[str]) -> None:
        try:
            cpu = self._proc.cpu_percent(interval=None)
            mem_mb = round(self._proc.memory_info().rss / (1024 * 1024), 2)
        except Exception:
            cpu, mem_mb = 0.0, 0.0
        status = "degraded" if unavailable else "healthy"
        self.db.execute(
            """
            INSERT INTO agent_health
                (endpoint_id, reported_at, status, cpu_percent, memory_mb, queue_depth,
                 dropped_events, active_collectors_json, unavailable_collectors_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.endpoint_id, utc_now_iso(), status, cpu, mem_mb,
                self.dispatcher.depth, self.dispatcher.dropped_count,
                json.dumps(active), json.dumps(unavailable),
            ),
        )
