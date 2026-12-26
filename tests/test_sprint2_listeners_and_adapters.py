"""Sprint 2 tests: native listeners, DeviceCache, dispatcher, reconciliation, and 14 vendor adapters."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from cybershield.collectors.linux.device_listener import translate_udev_event
from cybershield.collectors.windows.device_listener import (
    DBT_DEVICEARRIVAL,
    DBT_DEVICEREMOVECOMPLETE,
    DBT_DEVNODES_CHANGED,
    PBT_APMRESUMEAUTOMATIC,
    PBT_APMSUSPEND,
    translate_wm_devicechange,
    translate_wm_powerbroadcast,
)
from cybershield.database.connection import Database
from cybershield.hardware.device_cache import DeviceCache
from cybershield.hardware.event_dispatcher import HardwareEventDispatcher, RawDeviceNotification
from cybershield.hardware.reconciliation import ReconciliationCoordinator
from cybershield.hardware.session_manager import SessionManager
from cybershield.infrastructure.adapters import (
    ALL_ADAPTERS,
    get_adapter,
    list_adapter_capabilities,
    safe_xml_guard,
)
from cybershield.infrastructure.connectors import ConnectorRegistry
from cybershield.models.schemas import DeviceRecord


def test_windows_and_linux_native_event_translators():
    assert translate_wm_devicechange(DBT_DEVICEARRIVAL, "USB\\VID_1").action == "arrival"
    assert translate_wm_devicechange(DBT_DEVICEREMOVECOMPLETE, "USB\\VID_1").action == "removal"
    assert translate_wm_devicechange(DBT_DEVNODES_CHANGED).action == "change"
    assert translate_wm_devicechange(0x9999) is None
    assert translate_wm_powerbroadcast(PBT_APMSUSPEND).action == "suspend"
    assert translate_wm_powerbroadcast(PBT_APMRESUMEAUTOMATIC).action == "resume"

    fake_dev = SimpleNamespace(
        subsystem="usb",
        sys_path="/sys/devices/pci0000:00/1-2",
        properties={"ID_VENDOR_ID": "0781", "ID_MODEL_ID": "5581", "ID_SERIAL_SHORT": "ABC"},
        get=lambda k: "SanDisk_Ultra" if k == "ID_MODEL" else None,
    )
    for act, expected in [("add", "arrival"), ("remove", "removal"), ("change", "change"), ("bind", "bind"), ("unbind", "unbind")]:
        ev = translate_udev_event(act, fake_dev)
        assert ev is not None and ev.action == expected and ev.bus_type == "USB"
    assert translate_udev_event("ignored", fake_dev) is None


def test_device_cache_and_bounded_dispatcher_dedup_and_overflow():
    cache = DeviceCache()
    parent = DeviceRecord(device_uuid="p1", name="Composite Hub", hardware_class="usb_composite", instance_id="USB\\PARENT")
    child = DeviceRecord(device_uuid="c1", name="HID KB", hardware_class="usb_keyboard", instance_id="USB\\CHILD", parent_device="USB\\PARENT")
    cache.put(parent)
    cache.put(child)
    assert len(cache.find_composite_children("USB\\PARENT")) == 1
    removed = cache.mark_removed("USB\\CHILD")
    assert removed is not None and removed.name == "HID KB" and not removed.connected
    assert len(cache.recent_removals()) == 1

    seen = []
    overflows = []
    disp = HardwareEventDispatcher(maxsize=16, dedup_window_sec=5.0, on_event=seen.append, on_overflow=overflows.append)
    # Rapid duplicate collapses
    assert disp.submit(RawDeviceNotification(action="arrival", instance_id="USB\\X")) is True
    assert disp.submit(RawDeviceNotification(action="arrival", instance_id="USB\\X")) is False
    assert disp.deduplicated_count == 1
    # Fill queue without starting worker -> triggers overflow callback
    for i in range(25):
        disp.submit(RawDeviceNotification(action="arrival", instance_id=f"USB\\D{i}"))
    assert disp.dropped_count > 0 and len(overflows) > 0
    disp.start()
    disp.stop()
    assert len(seen) >= 16


def test_session_timeline_and_reconciliation_suspend_resume(tmp_path: Path):
    db = Database(tmp_path / "sess.db", hmac_key=b"s" * 32)
    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('EP1', 'EP1', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, hardware_class, first_observed, last_observed) VALUES ('u1', 'EP1', 'SanDisk', 'usb_storage', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")

    sm = SessionManager(db)
    sm.open_session("u1", "EP1", device_name="SanDisk", device_category="usb_storage", approval_status="unreviewed", risk_score=20)
    dur = sm.close_session("u1")
    assert dur is not None and dur >= 0.0
    rows = sm.query_timeline(period="today", category="usb_storage")
    assert len(rows) == 1 and rows[0]["device_name"] == "SanDisk"
    assert len(sm.query_timeline(period="all", device_query="SanDisk")) == 1

    calls = []
    rec = ReconciliationCoordinator(db, "EP1", lambda: (calls.append(1) or {"ok": True}))
    rec.handle_suspend()
    rec.handle_resume()
    assert len(calls) == 1
    types = {r[0] for r in db.fetch_all("SELECT event_type FROM security_events")}
    assert "MONITORING_GAP" in types and "MONITORING_RECOVERED" in types
    db.close()


def test_all_14_vendor_adapters_and_xxe_guard():
    assert len(ALL_ADAPTERS) == 14
    caps = list_adapter_capabilities()
    assert len(caps) == 14

    mt_cfg = (
        "/system identity\nset name=Office-MikroTik\n"
        "/ip dns\nset servers=192.168.1.10,1.1.1.1\n"
        "/user\nadd name=admin group=full password=SECRET_PW\n"
        "/ip firewall filter\nadd chain=input action=drop\n"
    )
    mt = get_adapter(raw_text=mt_cfg)
    assert mt.metadata.adapter_id == "mikrotik_routeros"
    parsed_mt = mt.parse(mt_cfg)
    assert parsed_mt["identity"] == "Office-MikroTik"
    assert "SECRET_PW" not in str(parsed_mt)

    cisco_cfg = (
        "version 15.7\nhostname CORE-SW1\n"
        "ip name-server 10.0.0.10\n"
        "username netops secret 5 $1$xyz$hash\n"
        "access-list 101 permit ip any any\n"
        "no ip http server\n"
    )
    cisco = get_adapter(raw_text=cisco_cfg)
    assert cisco.metadata.adapter_id == "cisco_ios"
    parsed_cisco = cisco.parse(cisco_cfg)
    assert parsed_cisco["identity"] == "CORE-SW1"
    assert parsed_cisco["remote_admin"]["http"] is False

    uci_cfg = "config wifi-iface\n\toption ssid 'CorpWiFi'\n\toption encryption 'psk2'\n\toption key 'WiFiSuperSecret'\n"
    wrt = get_adapter(raw_text=uci_cfg)
    assert wrt.metadata.adapter_id == "openwrt"
    parsed_wrt = wrt.parse(uci_cfg)
    assert "WiFiSuperSecret" not in str(parsed_wrt)

    forti_cfg = "config system global\nset hostname FG-01\nend\nconfig system admin\nedit \"fwadmin\"\nset password secret\nend\n"
    fg = get_adapter(raw_text=forti_cfg)
    assert fg.metadata.adapter_id == "fortinet"
    assert fg.parse(forti_cfg)["identity"] == "FG-01"

    with pytest.raises(ValueError, match="Unsafe XML"):
        safe_xml_guard('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>')


def test_connector_registry_stays_disabled_by_default(tmp_path: Path):
    db = Database(tmp_path / "conn.db")
    db.execute("INSERT INTO managed_infrastructure (infra_uuid, name, created_at) VALUES ('r1', 'Router-1', '2026-01-01T00:00:00Z')")
    reg = ConnectorRegistry(db)
    cid = reg.register_connector("r1", "snmpv3", management_address="192.168.1.1", credential_ref="vault:snmp_ro", enabled=False)
    res = reg.fetch_snapshot_read_only(cid)
    assert res["ok"] is False and res["status"] == "DISABLED"
    with pytest.raises(ValueError):
        reg.register_connector("r1", "snmpv3", management_address="not-an-ip", credential_ref="x")
    db.close()
