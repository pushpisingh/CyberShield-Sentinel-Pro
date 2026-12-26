"""Human-understandable hardware role classification, physical device counting, and safe label normalization."""

from __future__ import annotations

import re
from typing import Any

from cybershield.hardware.identity import canonical_device_path_stem, is_reliable_usb_serial

_MI_OR_COL_RE = re.compile(r"(&MI_[0-9A-F]{2}|&COL[0-9]{2})", re.IGNORECASE)
_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", re.IGNORECASE)

FRIENDLY_CLASS_LABELS: dict[str, str] = {
    "external_usb": "External USB",
    "usb_storage": "USB Flash Drive / Storage",
    "usb_keyboard": "USB Keyboard",
    "usb_mouse": "USB Mouse",
    "internal_keyboard": "Built-in Keyboard",
    "internal_touchpad": "Built-in Touchpad",
    "usb_hub": "USB Hub",
    "usb_composite": "USB Composite Device",
    "usb_camera": "USB Camera / Webcam",
    "usb_bluetooth": "USB Bluetooth Adapter",
    "usb_network": "USB Network Adapter",
    "usb_microphone": "USB Microphone",
    "usb_printer": "USB Printer",
    "usb_scanner": "USB Scanner",
    "usb_card_reader": "Memory Card Reader",
    "usb_serial": "USB Serial Adapter",
    "usb_tethering": "USB Tethering",
    "usb_unknown": "USB Interface / Unclassified",
    "usb_device": "USB Device",
    "hid_interface": "HID Sub-Interface",
    "bluetooth_peripheral": "Bluetooth Profile / Device",
    "network_controller": "Network Adapter",
    "pci_device": "Motherboard / PCIe Chipset",
    "audio_controller": "Audio Controller",
    "graphics": "Graphics Adapter",
    "ram": "System Memory (RAM)",
    "processor": "Processor (CPU)",
    "motherboard": "Motherboard",
    "battery": "Battery",
    "monitor": "Display / Monitor",
    "storage": "Internal Drive",
    "storage_controller": "Storage Controller",
    "bios_uefi": "BIOS / UEFI Firmware",
    "secure_boot": "Secure Boot",
    "tpm": "TPM Security Chip",
    "chassis_intrusion": "Chassis Sensor",
    "unknown": "Unidentified Device",
}


def friendly_class_name(raw_class: str | None) -> str:
    key = (raw_class or "unknown").strip().lower()
    return FRIENDLY_CLASS_LABELS.get(key, key.replace("_", " ").title())


def friendly_device_name(name: str | None, instance_id: str | None, hardware_class: str | None = None) -> str:
    """Turn raw `\\\\?\\HID#...` / `\\\\?\\USB#...` paths into clear, readable names without altering stored IDs."""
    nm = (name or "").strip()
    if nm and not nm.startswith("\\\\?\\"):
        return nm
    raw = (instance_id or nm or "").strip()
    up = raw.upper()
    m = _VID_PID_RE.search(raw)
    vp = f" ({m.group(1).upper()}:{m.group(2).upper()})" if m else ""
    if "USBSTOR" in up:
        ven = re.search(r"Ven_([^&#\\]+)", raw, re.I)
        prod = re.search(r"Prod_([^&#\\]+)", raw, re.I)
        if ven or prod:
            return " ".join(p for p in (ven.group(1) if ven else "", prod.group(1) if prod else "") if p).replace("_", " ").strip()
        return f"USB Storage Device{vp}"
    if up.startswith("\\\\?\\HID#") or up.startswith("HID\\"):
        if up.endswith("\\KBD"):
            return f"HID Keyboard Interface{vp}"
        if "COL" in up:
            return f"HID Control Collection{vp}"
        return f"HID Input Interface{vp}"
    if up.startswith("\\\\?\\USB#") or up.startswith("USB\\"):
        return f"USB Device{vp}"
    return nm or raw or friendly_class_name(hardware_class)


def _extract_reliable_serial(row: dict[str, Any]) -> str | None:
    ser = str(row.get("serial_number") or "").strip().upper()
    inst = str(row.get("instance_id") or "").strip()
    inst_up = inst.upper()
    if "&" in ser and "USBSTOR" in inst_up:
        ser = ser.rsplit("&", 1)[0].strip()
    if is_reliable_usb_serial(ser):
        return ser
    # Fall back to trailing segment of `USB\VID_xxxx&PID_xxxx\<SERIAL>` or `USBSTOR\...\<SERIAL>&0`
    if inst_up.startswith("USB\\") or inst_up.startswith("USBSTOR\\"):
        tail = inst.rsplit("\\", 1)[-1].strip().upper()
        if "&" in tail and inst_up.startswith("USBSTOR\\"):
            tail = tail.rsplit("&", 1)[0].strip()
        if is_reliable_usb_serial(tail):
            return tail
    return None


def classify_device_role(
    row: dict[str, Any],
    *,
    wmi_stems: set[str] | None = None,
    usb_parent_serials: set[str] | None = None,
    usb_composite_vidpids: set[str] | None = None,
) -> tuple[str, str, str]:
    """Return `(role, role_label, explanation)` for one `hardware_devices` row.

    Roles: `external_usb`, `internal_usb`, `internal_system`, `bluetooth_profile`,
    `network`, `child_interface`, `duplicate_path`, `unknown`.
    """
    cls = str(row.get("hardware_class") or "unknown").strip().lower()
    bus = str(row.get("bus_type") or "").strip().upper()
    inst = str(row.get("instance_id") or "").strip()
    inst_up = inst.upper()
    name_low = str(row.get("name") or "").strip().lower()
    is_raw = inst.startswith("\\\\?\\")
    stem = canonical_device_path_stem(inst)
    m_vp = _VID_PID_RE.search(inst) or None
    vp = f"{m_vp.group(1).upper()}:{m_vp.group(2).upper()}" if m_vp else (
        f"{str(row.get('vendor_id') or '').upper()}:{str(row.get('product_id') or '').upper()}"
        if row.get("vendor_id") and row.get("product_id") else ""
    )

    # 1. Duplicate raw `\\?\...` listener row when canonical WMI row with identical stem exists
    if is_raw and wmi_stems and stem and stem in wmi_stems:
        return "duplicate_path", "Listener Duplicate", f"Raw notification path duplicating WMI entry ({vp or 'same hardware'})."

    # 2. Internal laptop ACPI/PS2 keyboard & touchpad (even if legacy row says usb_keyboard/usb_mouse!)
    if bus == "ACPI" and (cls in ("usb_keyboard", "internal_keyboard") or "ps/2" in name_low or "keyboard" in name_low):
        return "internal_system", "Built-in Keyboard", "Internal laptop keyboard connected via ACPI/PS2 (not USB)."
    if bus == "ACPI" and (cls in ("usb_mouse", "internal_touchpad") or "synaptics" in name_low or "touchpad" in name_low or "pointing" in name_low):
        return "internal_system", "Built-in Touchpad", "Internal laptop touchpad connected via ACPI (not USB)."

    # 3. Child HID / MI_ / Col interfaces belonging to a composite USB dongle or peripheral
    if cls == "hid_interface" or (bus == "HID" and (is_raw or cls in ("usb_device", "unknown"))):
        return "child_interface", "HID Sub-Interface", f"Sub-interface of composite device {vp or 'HID'}."
    if _MI_OR_COL_RE.search(inst_up):
        # Keep built-in laptop webcam / Bluetooth adapter visible as internal_usb rather than hiding them completely
        if ("easycamera" in name_low or "integrated camera" in name_low or cls == "usb_camera") and ("5986:014F" in vp or "integrated" in name_low or "easycamera" in name_low):
            return "internal_usb", "Built-in USB Camera", "Internal laptop webcam connected over internal USB bus."
        if ("realtek bluetooth" in name_low or cls == "usb_bluetooth") and vp == "0BDA:C820":
            return "internal_usb", "Built-in Bluetooth", "Internal laptop Bluetooth radio on internal USB bus."
        if usb_composite_vidpids and vp and vp in usb_composite_vidpids:
            return "child_interface", "USB Sub-Interface", f"Child function of USB composite device {vp}."

    # 4. Internal USB hubs and known built-in laptop composite parents
    if cls == "usb_hub" or "root hub" in name_low or "generic usb hub" in name_low or vp == "8087:8000":
        return "internal_usb", "Internal USB Hub", "System USB controller root hub or internal motherboard hub."
    if vp in ("5986:014F", "0BDA:C820"):
        return "internal_usb", "Built-in USB Device", "Factory-installed internal laptop USB module (webcam/wireless/BT)."

    # 5. USBSTOR child grouped under its USB mass-storage parent when reliable serial matches
    if "USBSTOR" in inst_up and usb_parent_serials:
        ser = _extract_reliable_serial(row)
        if ser and ser in usb_parent_serials:
            return "child_interface", "Storage Disk Child", f"Disk layer of USB flash/storage device {vp or ser[:6]}."

    # 6. Genuine external physical USB devices!
    if bus == "USB" or cls.startswith("usb_"):
        if cls == "usb_storage" or "USBSTOR" in inst_up:
            return "external_usb", "External USB Storage", "Plugged-in physical USB flash drive or external disk."
        if cls == "usb_composite":
            return "external_usb", "External USB Device", f"Physical plugged-in composite USB device {vp} (groups its keyboard/mouse/HID interfaces)."
        if cls in ("usb_keyboard", "usb_mouse", "usb_camera", "usb_network", "usb_bluetooth", "usb_card_reader", "usb_printer", "usb_scanner", "usb_tethering", "usb_serial"):
            return "external_usb", "External USB Peripheral", f"Plugged-in physical {friendly_class_name(cls)}."
        return "external_usb", "External USB Device", f"Plugged-in physical USB device {vp or ''}".strip()

    # 7. Standard non-USB categories
    if cls == "bluetooth_peripheral" or bus == "BLUETOOTH":
        return "bluetooth_profile", "Bluetooth Profile", "Paired Bluetooth device or wireless profile."
    if cls == "network_controller":
        return "network", "Network Adapter", "Physical or virtual network interface."
    if cls in (
        "motherboard", "processor", "ram", "bios_uefi", "graphics", "audio_controller",
        "storage", "storage_controller", "tpm", "secure_boot", "chassis_intrusion",
        "battery", "monitor", "pci_device", "internal_keyboard", "internal_touchpad",
    ) or bus in ("PCIE", "ACPI", "DDR", "UEFI", "SMBIOS", "SOCKET", "SYSTEM", "IDE", "FIRMWARE"):
        return "internal_system", "Internal Hardware", f"Built-in PC component ({friendly_class_name(cls)})."
    return "unknown", "Unidentified Device", "Hardware entry without enough metadata to classify."


def _build_grouping_sets(rows: list[dict[str, Any]]) -> tuple[set[str], set[str], set[str]]:
    wmi_stems: set[str] = set()
    usb_parent_serials: set[str] = set()
    usb_composite_vidpids: set[str] = set()
    for r in rows:
        inst = str(r.get("instance_id") or "")
        inst_up = inst.upper()
        cls = str(r.get("hardware_class") or "").lower()
        if inst and not inst.startswith("\\\\?\\"):
            stem = canonical_device_path_stem(inst)
            if stem:
                wmi_stems.add(stem)
        if inst_up.startswith("USB\\") and "USBSTOR" not in inst_up and not _MI_OR_COL_RE.search(inst_up):
            ser = _extract_reliable_serial(r)
            if ser:
                usb_parent_serials.add(ser)
        if cls == "usb_composite":
            vid = str(r.get("vendor_id") or "").upper()
            pid = str(r.get("product_id") or "").upper()
            if vid and pid:
                usb_composite_vidpids.add(f"{vid}:{pid}")
    return wmi_stems, usb_parent_serials, usb_composite_vidpids


def annotate_devices(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach `_role`, `_role_label`, `_explanation`, `_friendly_name`, and `_friendly_class` to each device dict."""
    wmi_stems, parent_sers, comp_vps = _build_grouping_sets(rows)
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        role, role_lbl, expl = classify_device_role(
            d, wmi_stems=wmi_stems, usb_parent_serials=parent_sers, usb_composite_vidpids=comp_vps
        )
        d["_role"] = role
        d["_role_label"] = role_lbl
        d["_explanation"] = expl
        d["_friendly_name"] = friendly_device_name(d.get("name"), d.get("instance_id"), d.get("hardware_class"))
        d["_friendly_class"] = friendly_class_name(d.get("hardware_class"))
        out.append(d)
    return out


def compute_device_summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    """Compute transparent physical vs raw PnP counts for the Dashboard."""
    annotated = annotate_devices(rows)
    summary = {
        "total_rows": len(annotated),
        "connected_rows": 0,
        "physical_connected": 0,
        "external_usb_connected": 0,
        "internal_usb_connected": 0,
        "child_interfaces_connected": 0,
        "duplicate_paths_connected": 0,
        "internal_system_connected": 0,
        "bluetooth_profiles_connected": 0,
        "network_connected": 0,
        "unknown_connected": 0,
        "disconnected_history": 0,
    }
    for d in annotated:
        if not d.get("connected"):
            summary["disconnected_history"] += 1
            continue
        summary["connected_rows"] += 1
        role = d["_role"]
        if role == "external_usb":
            summary["external_usb_connected"] += 1
            summary["physical_connected"] += 1
        elif role == "internal_usb":
            summary["internal_usb_connected"] += 1
            summary["physical_connected"] += 1
        elif role == "internal_system":
            summary["internal_system_connected"] += 1
            summary["physical_connected"] += 1
        elif role == "bluetooth_profile":
            summary["bluetooth_profiles_connected"] += 1
            summary["physical_connected"] += 1
        elif role == "network":
            summary["network_connected"] += 1
            summary["physical_connected"] += 1
        elif role == "child_interface":
            summary["child_interfaces_connected"] += 1
        elif role == "duplicate_path":
            summary["duplicate_paths_connected"] += 1
        else:
            summary["unknown_connected"] += 1
            summary["physical_connected"] += 1
    return summary


def normalize_existing_device_labels(db: Any) -> int:
    """Safely fix mislabeled `hardware_devices` class/bus/name fields without touching events, sessions, or HMAC chains."""
    rows = [dict(r) for r in db.fetch_all("SELECT device_uuid, name, hardware_class, bus_type, instance_id FROM hardware_devices")]
    updated = 0
    with db.transaction() as tx:
        for r in rows:
            cls = str(r.get("hardware_class") or "unknown").lower()
            bus = str(r.get("bus_type") or "").upper()
            inst = str(r.get("instance_id") or "")
            inst_up = inst.upper()
            nm = str(r.get("name") or "")
            nm_low = nm.lower()
            new_cls = cls
            new_bus = r.get("bus_type")
            new_name = nm

            if bus == "ACPI" and (cls == "usb_keyboard" or "ps/2 keyboard" in nm_low):
                new_cls = "internal_keyboard"
            elif bus == "ACPI" and (cls == "usb_mouse" or "synaptics" in nm_low or "touchpad" in nm_low):
                new_cls = "internal_touchpad"
            elif (bus == "HID" or inst_up.startswith("\\\\?\\HID#") or inst_up.startswith("HID\\")) and cls in ("usb_device", "unknown"):
                new_cls = "hid_interface"
                new_bus = "HID"
            elif "USBSTOR" in inst_up and cls in ("unknown", "usb_device"):
                new_cls = "usb_storage"
                new_bus = "USB"
            if nm.startswith("\\\\?\\"):
                new_name = friendly_device_name(nm, inst, new_cls)

            if new_cls != cls or new_bus != r.get("bus_type") or new_name != nm:
                tx.execute(
                    "UPDATE hardware_devices SET hardware_class = ?, bus_type = ?, name = ? WHERE device_uuid = ?",
                    (new_cls, new_bus, new_name, r["device_uuid"]),
                )
                updated += 1
    return updated
