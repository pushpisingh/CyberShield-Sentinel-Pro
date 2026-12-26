"""Hardware Digital Passport — 12-tab detailed investigation dialog (Section 19)."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from pathlib import Path

from cybershield.core.time_utils import format_local
from cybershield.database.connection import Database
from cybershield.reports.passport_pdf import export_hardware_passport_pdf


def _kv_table(pairs: list[tuple[str, Any]]) -> QTableWidget:
    tbl = QTableWidget(len(pairs), 2)
    tbl.setHorizontalHeaderLabels(["Attribute", "Value"])
    tbl.horizontalHeader().setStretchLastSection(True)
    tbl.setColumnWidth(0, 220)
    tbl.setEditTriggers(QTableWidget.NoEditTriggers)
    for row_i, (k, v) in enumerate(pairs):
        tbl.setItem(row_i, 0, QTableWidgetItem(str(k)))
        tbl.setItem(row_i, 1, QTableWidgetItem("Unavailable" if v is None or v == "" else str(v)))
    return tbl


class HardwareDetailsDialog(QDialog):
    """12-tab Hardware Digital Passport for inspecting a single device."""

    def __init__(self, db: Database, device_uuid: str, tz_name: str = "local", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db = db
        self.device_uuid = device_uuid
        self.tz_name = tz_name
        row = db.fetch_one("SELECT * FROM hardware_devices WHERE device_uuid = ?", (device_uuid,))
        self.dev = dict(row) if row else {}

        self.setWindowTitle(f"Hardware Digital Passport — {self.dev.get('name', device_uuid)}")
        self.resize(920, 620)

        root = QVBoxLayout(self)
        hdr = QLabel(f"{self.dev.get('name', 'Unknown Device')}  [{self.dev.get('hardware_class', 'unknown')}]")
        hdr.setObjectName("PageTitle")
        root.addWidget(hdr)

        sub = QLabel(
            f"UUID: {device_uuid}  |  Approval: {self.dev.get('approval_status', 'unreviewed').upper()}  |  "
            f"Integrity: {self.dev.get('integrity_status', 'unverified').upper()}  |  "
            f"Identity Confidence: {self.dev.get('identity_confidence', 0.0)}"
        )
        sub.setObjectName("PageSub")
        root.addWidget(sub)

        tabs = QTabWidget()
        root.addWidget(tabs, 1)

        d = self.dev
        # 1. OVERVIEW
        tabs.addTab(_kv_table([
            ("Device Name", d.get("name")),
            ("Hardware Class", d.get("hardware_class")),
            ("Subclass", d.get("device_subclass")),
            ("Endpoint", d.get("endpoint_id")),
            ("Connected", "Yes" if d.get("connected") else "No"),
            ("First Observed", format_local(d.get("first_observed"), tz_name)),
            ("Last Observed", format_local(d.get("last_observed"), tz_name)),
            ("Owner", d.get("owner")),
            ("Department", d.get("department")),
            ("Asset Tag", d.get("asset_tag")),
            ("Monitoring Source", d.get("monitoring_source")),
        ]), "OVERVIEW")

        # 2. HARDWARE
        tabs.addTab(_kv_table([
            ("Manufacturer", d.get("manufacturer")),
            ("Model", d.get("model")),
            ("Hardware Revision", d.get("hardware_revision")),
            ("Firmware Version", d.get("firmware_version")),
            ("Driver Version", d.get("driver_version")),
            ("Bus Type", d.get("bus_type")),
            ("Connection Type", d.get("connection_type")),
            ("Port Info", d.get("port_info")),
            ("Storage Capacity (bytes)", d.get("storage_capacity_bytes")),
            ("OS Path", d.get("os_path")),
            ("Metadata", d.get("metadata_json")),
        ]), "HARDWARE")

        # 3. IDENTITY
        id_rows = db.fetch_all("SELECT identifier_type, identifier_value, confidence, source, recorded_at FROM device_identifiers WHERE device_uuid = ?", (device_uuid,))
        id_tbl = QTableWidget(len(id_rows), 5)
        id_tbl.setHorizontalHeaderLabels(["Type", "Value", "Confidence", "Source", "Recorded"])
        id_tbl.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(id_rows):
            for c, val in enumerate([r["identifier_type"], r["identifier_value"], r["confidence"], r["source"], format_local(r["recorded_at"], tz_name)]):
                id_tbl.setItem(i, c, QTableWidgetItem(str(val)))
        tabs.addTab(id_tbl, "IDENTITY")

        # 4. CONNECTIONS
        sess = db.fetch_all("SELECT connected_at, disconnected_at, duration_seconds, certainty, source FROM device_sessions WHERE device_uuid = ? ORDER BY id DESC LIMIT 100", (device_uuid,))
        st = QTableWidget(len(sess), 5)
        st.setHorizontalHeaderLabels(["Connected", "Disconnected", "Duration (s)", "Certainty", "Source"])
        st.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(sess):
            st.setItem(i, 0, QTableWidgetItem(format_local(r["connected_at"], tz_name)))
            st.setItem(i, 1, QTableWidgetItem(format_local(r["disconnected_at"], tz_name) if r["disconnected_at"] else "Active"))
            st.setItem(i, 2, QTableWidgetItem(str(round(r["duration_seconds"], 1)) if r["duration_seconds"] is not None else "-"))
            st.setItem(i, 3, QTableWidgetItem(str(r["certainty"])))
            st.setItem(i, 4, QTableWidgetItem(str(r["source"])))
        tabs.addTab(st, "CONNECTIONS")

        # 5. TIMELINE
        evs = db.fetch_all("SELECT timestamp, event_type, severity, certainty, summary FROM security_events WHERE device_uuid = ? ORDER BY id DESC LIMIT 100", (device_uuid,))
        et = QTableWidget(len(evs), 5)
        et.setHorizontalHeaderLabels(["Timestamp", "Event Type", "Severity", "Certainty", "Summary"])
        et.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(evs):
            et.setItem(i, 0, QTableWidgetItem(format_local(r["timestamp"], tz_name)))
            et.setItem(i, 1, QTableWidgetItem(r["event_type"]))
            et.setItem(i, 2, QTableWidgetItem(r["severity"]))
            et.setItem(i, 3, QTableWidgetItem(r["certainty"]))
            et.setItem(i, 4, QTableWidgetItem(r["summary"]))
        tabs.addTab(et, "TIMELINE")

        # 6. BASELINE
        tabs.addTab(_kv_table([
            ("Baseline Version", d.get("baseline_version")),
            ("Integrity Status", d.get("integrity_status")),
            ("Note", "Approve endpoint baselines in the Trusted Baselines module."),
        ]), "BASELINE")

        # 7. INTEGRITY
        fw_res = db.fetch_all("SELECT overall_status, reference_package_status, installed_version_status, installed_measurement_status, verified_at FROM verification_results WHERE asset_uuid = ? ORDER BY id DESC LIMIT 20", (device_uuid,))
        ft = QTableWidget(len(fw_res), 5)
        ft.setHorizontalHeaderLabels(["Overall", "Ref Pkg", "Version", "Measurement", "Verified"])
        ft.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(fw_res):
            for c, val in enumerate([r[0], r[1], r[2], r[3], format_local(r[4], tz_name)]):
                ft.setItem(i, c, QTableWidgetItem(str(val)))
        tabs.addTab(ft, "INTEGRITY")

        # 8. INTERFACES
        tabs.addTab(_kv_table([
            ("Parent Device", d.get("parent_device")),
            ("Child Interfaces", d.get("child_interfaces_json")),
            ("Capabilities", d.get("capabilities_json")),
            ("MAC Address", d.get("mac_address")),
            ("IP Address", d.get("ip_address")),
        ]), "INTERFACES")

        # 9. CHANGES
        obs = db.fetch_all("SELECT observed_at, snapshot_hash, connected, source FROM hardware_observations WHERE device_uuid = ? ORDER BY id DESC LIMIT 50", (device_uuid,))
        ot = QTableWidget(len(obs), 4)
        ot.setHorizontalHeaderLabels(["Observed At", "Snapshot SHA-256", "Connected", "Source"])
        ot.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(obs):
            ot.setItem(i, 0, QTableWidgetItem(format_local(r["observed_at"], tz_name)))
            ot.setItem(i, 1, QTableWidgetItem(str(r["snapshot_hash"])[:24] + "..."))
            ot.setItem(i, 2, QTableWidgetItem("Yes" if r["connected"] else "No"))
            ot.setItem(i, 3, QTableWidgetItem(str(r["source"])))
        tabs.addTab(ot, "CHANGES")

        # 10. SECURITY
        al = db.fetch_all("SELECT created_at, rule_id, severity, risk_score, title, status FROM security_alerts WHERE asset_id = ? ORDER BY created_at DESC LIMIT 50", (device_uuid,))
        at = QTableWidget(len(al), 6)
        at.setHorizontalHeaderLabels(["Time", "Rule", "Severity", "Risk", "Title", "Status"])
        at.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(al):
            for c, val in enumerate([format_local(r[0], tz_name), r[1], r[2], r[3], r[4], r[5]]):
                at.setItem(i, c, QTableWidgetItem(str(val)))
        tabs.addTab(at, "SECURITY")

        # 11. INSPECTION
        insp = db.fetch_all("SELECT inspection_date, asset_tag, seal_number, inspector_name, status, notes FROM physical_inspections WHERE asset_uuid = ? ORDER BY inspection_date DESC", (device_uuid,))
        it = QTableWidget(len(insp), 6)
        it.setHorizontalHeaderLabels(["Date", "Asset Tag", "Seal #", "Inspector", "Status", "Notes"])
        it.horizontalHeader().setStretchLastSection(True)
        for i, r in enumerate(insp):
            for c, val in enumerate([format_local(r[0], tz_name), r[1], r[2], r[3], r[4], r[5]]):
                it.setItem(i, c, QTableWidgetItem(str(val)))
        tabs.addTab(it, "INSPECTION")

        # 12. ADMINISTRATION
        tabs.addTab(_kv_table([
            ("Approval Status", d.get("approval_status")),
            ("Owner", d.get("owner")),
            ("Department", d.get("department")),
            ("Asset Tag", d.get("asset_tag")),
            ("Risk Score", d.get("risk_score")),
        ]), "ADMINISTRATION")

        btn_row = QHBoxLayout()
        pdf_btn = QPushButton("Export PDF Passport")
        pdf_btn.setObjectName("PrimaryBtn")
        pdf_btn.clicked.connect(self._export_pdf)
        btn_row.addWidget(pdf_btn)
        btn_row.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        root.addLayout(btn_row)

    def _export_pdf(self) -> None:
        fpath, _ = QFileDialog.getSaveFileName(self, "Save Hardware Passport PDF", f"passport_{self.device_uuid[:8]}.pdf", "PDF (*.pdf)")
        if not fpath:
            return
        try:
            export_hardware_passport_pdf(self.db, self.device_uuid, Path(fpath), tz_name=self.tz_name)
            QMessageBox.information(self, "Exported", f"Hardware Passport PDF saved to:\n{fpath}")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))
