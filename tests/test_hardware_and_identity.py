"""Hardware inventory, identity, missing serial, reconnect, and Linux sysfs/arp tests."""

from pathlib import Path

from cybershield.collectors.base import CollectionResult
from cybershield.collectors.linux.collector import LinuxHardwareCollector, parse_proc_arp
from cybershield.database.connection import Database
from cybershield.hardware.identity import compute_identity_confidence, stable_device_uuid
from cybershield.hardware.inventory import HardwareInventoryEngine
from cybershield.models.schemas import DeviceRecord


def test_identical_devices_without_serial_remain_distinct():
    d1 = DeviceRecord(name="USB Flash", hardware_class="usb_storage", vendor_id="0781", product_id="5567", instance_id="USB\\PORT1", endpoint_id="ep1")
    d2 = DeviceRecord(name="USB Flash", hardware_class="usb_storage", vendor_id="0781", product_id="5567", instance_id="USB\\PORT2", endpoint_id="ep1")
    assert stable_device_uuid(d1) != stable_device_uuid(d2)
    assert compute_identity_confidence(d1) < 0.7


def test_device_lifecycle_insert_disconnect_reconnect_fw_change_and_gap(tmp_path: Path):
    db = Database(tmp_path / "hw.db", hmac_key=b"k" * 32)
    eng = HardwareInventoryEngine(db, endpoint_id="LAB-PC")

    usb = DeviceRecord(name="SanDisk Ultra", hardware_class="usb_storage", bus_type="USB", vendor_id="0781", product_id="5581", serial_number="SN123", instance_id="USB\\SN123")
    unk = DeviceRecord(name="Unidentified USB", hardware_class="usb_unknown", bus_type="USB", instance_id="USB\\UNK1")
    bios = DeviceRecord(name="BIOS/UEFI", hardware_class="bios_uefi", firmware_version="1.0.0", instance_id="BIOS:0")

    r1 = CollectionResult(devices=[usb, unk, bios], host_info={"hostname": "LAB-PC"}, unavailable_sources={"tpm": "Access denied"})
    ev1 = eng.reconcile(r1, is_initial_scan=True)
    assert any(e.event_type == "DEVICE_OBSERVED" for e in ev1)
    assert any(e.event_type == "MONITORING_GAP" for e in ev1)
    assert db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices") == 3

    # Disconnect USB + update BIOS firmware version
    bios2 = DeviceRecord(name="BIOS/UEFI", hardware_class="bios_uefi", firmware_version="1.1.0", instance_id="BIOS:0")
    ev2 = eng.reconcile(CollectionResult(devices=[unk, bios2], host_info={"hostname": "LAB-PC"}))
    types2 = {e.event_type for e in ev2}
    assert "DEVICE_DISCONNECTED" in types2
    assert "FIRMWARE_VERSION_CHANGED" in types2

    # Reconnect USB
    ev3 = eng.reconcile(CollectionResult(devices=[usb, unk, bios2], host_info={"hostname": "LAB-PC"}))
    assert any(e.event_type == "DEVICE_RECONNECTED" for e in ev3)
    assert db.fetch_scalar("SELECT COUNT(*) FROM device_sessions WHERE device_uuid = ?", (stable_device_uuid(usb),)) == 2
    ok, count, err = db.verify_event_chain()
    assert ok, err
    assert count >= 6
    db.close()


def test_linux_sysfs_and_proc_arp_parsing(tmp_path: Path):
    sys_root = tmp_path / "sys"
    proc_root = tmp_path / "proc"
    dmi = sys_root / "class" / "dmi" / "id"
    dmi.mkdir(parents=True)
    (dmi / "board_name").write_text("TestBoard-X1", encoding="utf-8")
    (dmi / "board_vendor").write_text("LENOVO", encoding="utf-8")
    (dmi / "bios_version").write_text("9ACN32WW", encoding="utf-8")

    usb = sys_root / "bus" / "usb" / "devices" / "1-1"
    usb.mkdir(parents=True)
    (usb / "idVendor").write_text("046d", encoding="utf-8")
    (usb / "idProduct").write_text("c52b", encoding="utf-8")
    (usb / "product").write_text("Logitech Receiver", encoding="utf-8")

    arp = proc_root / "net" / "arp"
    arp.parent.mkdir(parents=True)
    arp.write_text(
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         14:cc:20:aa:bb:cc     *        eth0\n"
        "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n",
        encoding="utf-8",
    )

    col = LinuxHardwareCollector(endpoint_id="LNX-1", sys_root=sys_root, proc_root=proc_root)
    res = col.collect()
    names = {d.name for d in res.devices}
    assert "TestBoard-X1" in names
    assert "Logitech Receiver" in names
    assert len(res.network_neighbors) == 1
    assert res.network_neighbors[0].mac_address == "14:CC:20:AA:BB:CC"
    assert len(parse_proc_arp(arp.read_text())) == 1
