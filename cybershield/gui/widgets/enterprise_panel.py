"""Enterprise tabs hosted inside Module 18 (Endpoint Management) — zero extra sidebar items."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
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

from cybershield.security.runtime import SecurityRuntime


def _tbl(headers: list[str]) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(QTableWidget.SelectRows)
    t.setSelectionMode(QTableWidget.SingleSelection)
    t.setEditTriggers(QTableWidget.NoEditTriggers)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
    return t


class EnterpriseControlsWidget(QWidget):
    """Asset Registry, Maintenance Requests, Integrity Scheduler, and 4-Axis Coverage Matrix."""

    def __init__(self, sec_runtime: SecurityRuntime, parent=None) -> None:
        super().__init__(parent)
        self.sec = sec_runtime
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 6, 0, 0)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        self.tabs.addTab(self._build_assets_tab(), "Asset Registry")
        self.tabs.addTab(self._build_changes_tab(), "Maintenance Requests")
        self.tabs.addTab(self._build_sched_tab(), "Verification Scheduler")
        self.tabs.addTab(self._build_coverage_tab(), "Coverage Matrix")

    def _guard(self, perm: str) -> Optional[str]:
        try:
            return self.sec.authorize(perm)
        except PermissionError as exc:
            QMessageBox.warning(self, "Authorization Required", str(exc))
            return None

    def _build_assets_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_add = QPushButton("Register Asset")
        b_add.setObjectName("PrimaryBtn")
        b_add.clicked.connect(self._register_asset)
        b_tr = QPushButton("Transfer Ownership")
        b_tr.clicked.connect(self._transfer_owner)
        b_qr = QPushButton("Show Safe QR Payload")
        b_qr.clicked.connect(self._show_qr)
        b_exp = QPushButton("Export CSV")
        b_exp.clicked.connect(self._export_csv)
        bar.addWidget(b_add)
        bar.addWidget(b_tr)
        bar.addWidget(b_qr)
        bar.addWidget(b_exp)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_assets = _tbl(["Asset Tag", "Device Name", "Type", "Owner", "Department", "State"])
        lay.addWidget(self.tbl_assets, 1)
        return w

    def _register_asset(self) -> None:
        actor = self._guard("manage_assets")
        if not actor:
            return
        tag, ok = QInputDialog.getText(self, "Register Asset", "Asset Tag (e.g. AST-001):")
        if not ok or not tag.strip():
            return
        name, ok = QInputDialog.getText(self, "Register Asset", "Device Name:")
        if not ok or not name.strip():
            return
        dept, _ = QInputDialog.getText(self, "Department", "Department:")
        try:
            aid = self.sec.assets.register_asset(tag.strip(), name.strip(), department=dept.strip() or None)
            self.sec.audit.record(actor, "asset_registered", "asset", aid, {"tag": tag.strip()})
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Asset Error", str(exc))

    def _transfer_owner(self) -> None:
        actor = self._guard("manage_assets")
        if not actor:
            return
        row = self.tbl_assets.currentRow()
        if row < 0:
            return
        aid = self.tbl_assets.item(row, 0).data(Qt.UserRole)
        owner, ok = QInputDialog.getText(self, "Transfer Ownership", "New Owner:")
        if not ok or not owner.strip():
            return
        dept, _ = QInputDialog.getText(self, "Transfer Ownership", "New Department:")
        self.sec.assets.transfer_ownership(str(aid), owner.strip(), dept.strip())
        self.sec.audit.record(actor, "asset_transferred", "asset", str(aid), {"owner": owner.strip()})
        self.refresh_all()

    def _show_qr(self) -> None:
        row = self.tbl_assets.currentRow()
        if row < 0:
            return
        aid = self.tbl_assets.item(row, 0).data(Qt.UserRole)
        payload = self.sec.assets.qr_label_payload(str(aid))
        QMessageBox.information(self, "Safe QR Label Payload", payload)

    def _export_csv(self) -> None:
        p, _ = QFileDialog.getSaveFileName(self, "Export Asset Registry CSV", "assets.csv", "CSV (*.csv)")
        if not p:
            return
        self.sec.assets.export_csv(Path(p))
        QMessageBox.information(self, "Exported", f"Asset CSV written to:\n{p}")

    def _build_changes_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b = QPushButton("Create Component-Scoped Maintenance Request")
        b.setObjectName("PrimaryBtn")
        b.clicked.connect(self._new_change)
        bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_chg = _tbl(["Change ID", "Endpoint", "Description", "Components", "Approved By", "Status"])
        lay.addWidget(self.tbl_chg, 1)
        return w

    def _new_change(self) -> None:
        actor = self._guard("manage_maintenance")
        if not actor:
            return
        ep, ok = QInputDialog.getText(self, "Maintenance Request", "Endpoint ID:", text=self.sec.endpoint_id)
        if not ok or not ep.strip():
            return
        desc, ok = QInputDialog.getText(self, "Maintenance Request", "Description:")
        if not ok or not desc.strip():
            return
        comp, ok = QInputDialog.getText(self, "Authorized Components", "Comma-separated keys (e.g. RAM:DIMM0):")
        if not ok or not comp.strip():
            return
        comps = [c.strip() for c in comp.split(",") if c.strip()]
        cid = self.sec.changes.create_change_request(ep.strip(), desc.strip(), comps, approved_by=actor)
        self.sec.audit.record(actor, "maintenance_created", "change_request", cid, {"components": comps})
        self.refresh_all()

    def _build_sched_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        b_run = QPushButton("Run Due Scheduled Jobs")
        b_run.setObjectName("PrimaryBtn")
        b_run.clicked.connect(self._run_sched)
        bar.addWidget(b_run)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_sched = _tbl(["Job Name", "OK", "Detail", "Executed At"])
        lay.addWidget(self.tbl_sched, 1)
        return w

    def _run_sched(self) -> None:
        res = self.sec.scheduler.run_due()
        QMessageBox.information(self, "Scheduler Run", f"Executed {len(res)} due task(s).")
        self.refresh_all()

    def _build_coverage_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.txt_cov = QTextEdit()
        self.txt_cov.setReadOnly(True)
        lay.addWidget(self.txt_cov, 1)
        return w

    def refresh_all(self) -> None:
        rows = self.sec.db.fetch_all("SELECT asset_uuid, asset_number, device_name, asset_type, assigned_employee, department, operational_state FROM enterprise_assets ORDER BY asset_number")
        self.tbl_assets.setRowCount(len(rows))
        for r, d in enumerate(rows):
            vals = [d["asset_number"], d["device_name"], d["asset_type"], d["assigned_employee"] or "Unassigned", d["department"] or "", d["operational_state"]]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(str(v))
                if c == 0:
                    it.setData(Qt.UserRole, d["asset_uuid"])
                self.tbl_assets.setItem(r, c, it)

        chg_rows = self.sec.db.fetch_all("SELECT change_id, asset_id, requested_change, approved_components_json, approved_by, status FROM change_requests ORDER BY created_at DESC LIMIT 100")
        self.tbl_chg.setRowCount(len(chg_rows))
        for r, d in enumerate(chg_rows):
            vals = [d["change_id"], d["asset_id"], d["requested_change"], d["approved_components_json"], d["approved_by"] or "", d["status"]]
            for c, v in enumerate(vals):
                self.tbl_chg.setItem(r, c, QTableWidgetItem(str(v)))

        hist = self.sec.scheduler.history()
        self.tbl_sched.setRowCount(len(hist))
        for r, h in enumerate(hist):
            vals = [h.get("task_name", ""), h.get("ok", ""), h.get("detail", ""), h.get("executed_at", "")]
            for c, v in enumerate(vals):
                self.tbl_sched.setItem(r, c, QTableWidgetItem(str(v)))

        hw_n = int(self.sec.db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"))
        states = {
            "hardware_inventory": "Verified" if hw_n > 0 else "Unavailable",
            "event_integrity": "Verified" if getattr(self.sec.db, "_hmac_key", None) else "Unavailable",
            "application_manifest": "Verified" if "VERIFIED" in str(self.sec.last_manifest_result.get("status", "")) else "Not Configured",
            "tpm": "Unavailable",
        }
        self.txt_cov.setPlainText(json.dumps(self.sec.coverage_summary(states), indent=2))
