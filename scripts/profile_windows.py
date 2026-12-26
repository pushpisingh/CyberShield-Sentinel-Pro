"""Per-query Windows WMI vs PowerShell profiler."""

from __future__ import annotations

import json
import time


def profile_wmi() -> dict:
    import pythoncom  # type: ignore
    import win32com.client  # type: ignore

    pythoncom.CoInitialize()
    timings: dict[str, float | int] = {}
    t_all = time.perf_counter()
    try:
        t0 = time.perf_counter()
        wmi = win32com.client.GetObject("winmgmts:")
        timings["wmi_connect_s"] = round(time.perf_counter() - t0, 3)

        queries = [
            ("computer_system", "SELECT Manufacturer,Model,Name FROM Win32_ComputerSystem"),
            ("baseboard", "SELECT Manufacturer,Product,SerialNumber,Version FROM Win32_BaseBoard"),
            ("bios", "SELECT Manufacturer,SMBIOSBIOSVersion,SerialNumber FROM Win32_BIOS"),
            ("cpu", "SELECT Name,Manufacturer,ProcessorId,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed FROM Win32_Processor"),
            ("ram", "SELECT Manufacturer,PartNumber,SerialNumber,Capacity,Speed,DeviceLocator FROM Win32_PhysicalMemory"),
            ("gpu", "SELECT Name,AdapterCompatibility,DriverVersion,PNPDeviceID FROM Win32_VideoController"),
            ("disk", "SELECT Model,Manufacturer,SerialNumber,InterfaceType,MediaType,Size,FirmwareRevision,PNPDeviceID FROM Win32_DiskDrive"),
            ("net", "SELECT Name,Manufacturer,MACAddress,PNPDeviceID,PhysicalAdapter,NetEnabled FROM Win32_NetworkAdapter WHERE Name IS NOT NULL"),
            ("enclosure", "SELECT Manufacturer,SerialNumber,SecurityStatus,SMBIOSAssetTag FROM Win32_SystemEnclosure"),
            ("pnp", "SELECT Name,Manufacturer,DeviceID,PNPClass,Service,Status FROM Win32_PnPEntity WHERE Present = TRUE"),
        ]
        for label, q in queries:
            ts = time.perf_counter()
            rows = list(wmi.ExecQuery(q))
            timings[f"{label}_s"] = round(time.perf_counter() - ts, 3)
            timings[f"{label}_n"] = len(rows)
        timings["total_wmi_s"] = round(time.perf_counter() - t_all, 3)
    finally:
        pythoncom.CoUninitialize()
    return timings


if __name__ == "__main__":
    print(json.dumps(profile_wmi(), indent=2))
