"""Main PySide6 enterprise desktop window hosting all 22 CyberShield Sentinel Pro modules."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Optional

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from cybershield import __app_name__, __organization__, __version__
from cybershield.core.config import AppConfig, save_config
from cybershield.core.constants import InspectionStatus, InvestigationStatus, RiskSeverity
from cybershield.core.time_utils import format_local, utc_now_iso
from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database
from cybershield.gui.dialogs.device_detail_dialog import HardwareDetailsDialog
from cybershield.gui.dialogs.security_dialogs import AdminLoginDialog, FirstRunSecurityWizard
from cybershield.gui.themes.styles import build_stylesheet
from cybershield.gui.widgets.common import MiniBarChart, StatusBadge, SummaryCard
from cybershield.gui.widgets.enterprise_panel import EnterpriseControlsWidget
from cybershield.gui.widgets.relationship_map import DeviceRelationshipMapWidget
from cybershield.gui.widgets.security_command_center import SecurityCommandCenterWidget
from cybershield.hardware.acceptance_wizard import ACCEPTANCE_CATEGORIES, AcceptanceWizardController
from cybershield.hardware.classification import (
    annotate_devices,
    compute_device_summary,
    friendly_class_name,
    normalize_existing_device_labels,
)
from cybershield.hardware.filters import list_bluetooth_devices, list_internal_components, list_usb_devices
from cybershield.hardware.session_manager import SessionManager
from cybershield.infrastructure.adapters import list_adapter_capabilities
from cybershield.infrastructure.router_manager import InfrastructureManager
from cybershield.integrity.baseline_comparison import compare_hardware_to_baseline
from cybershield.integrity.baseline_manager import BaselineManager
from cybershield.integrity.firmware_verification import FirmwareVerificationEngine
from cybershield.integrity.hardware_matrix import build_hardware_integrity_matrix, compute_asset_trust_assessment
from cybershield.integrity.physical_inspection import PhysicalInspectionManager
from cybershield.intelligence.anomaly_engine import AnomalyEngine
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.management.enrollment import EnrollmentManager
from cybershield.reports.generator import ReportGenerator
from cybershield.security.audit import AuditLogger
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.runtime import SecurityRuntime
from cybershield.services.agent import MonitoringAgent


SIDEBAR_MODULES: list[str] = [
    "01  Dashboard",
    "02  Live Monitoring",
    "03  Hardware Inventory",
    "04  USB Security",
    "05  Network Inventory",
    "06  Router Security",
    "07  Switch & Access Points",
    "08  Firmware Integrity",
    "09  Hardware Integrity",
    "10  Trusted Baselines",
    "11  Bluetooth Security",
    "12  Physical Inspections",
    "13  Security Alerts",
    "14  Investigation Center",
    "15  Device Approvals",
    "16  Security Policies",
    "17  Event History",
    "18  Endpoint Management",
    "19  Reports",
    "20  System Health",
    "21  Settings",
    "22  About",
]


def _sev_color(sev: str) -> str:
    low = (sev or "").lower()
    if "critical" in low:
        return "#EF4444"
    if "high" in low:
        return "#F97316"
    if "medium" in low:
        return "#F59E0B"
    if "low" in low:
        return "#38BDF8"
    return "#22C55E"


def _make_table(headers: list[str]) -> QTableWidget:
    tbl = QTableWidget(0, len(headers))
    tbl.setHorizontalHeaderLabels(headers)
    tbl.setAlternatingRowColors(True)
    tbl.setSelectionBehavior(QTableWidget.SelectRows)
    tbl.setSelectionMode(QTableWidget.SingleSelection)
    tbl.setEditTriggers(QTableWidget.NoEditTriggers)
    tbl.verticalHeader().setVisible(False)
    tbl.horizontalHeader().setStretchLastSection(True)
    tbl.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
    return tbl


def _populate_table(tbl: QTableWidget, rows: list[list[Any]], color_col: int | None = None, row_ids: list[str] | None = None) -> None:
    tbl.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            text = "Unavailable" if val is None or val == "" else str(val)
            item = QTableWidgetItem(text)
            if c_idx == 0 and row_ids and r_idx < len(row_ids):
                item.setData(Qt.UserRole, row_ids[r_idx])
            if color_col is not None and c_idx == color_col:
                item.setForeground(QColor(_sev_color(text)))
            tbl.setItem(r_idx, c_idx, item)


def _populate_check_table(
    tbl: QTableWidget,
    rows: list[list[Any]],
    *,
    color_col: int | None = None,
    row_ids: list[str] | None = None,
) -> None:
    """Populate a table whose column 0 is an interactive checkbox (`✓`) storing the row UUID in Qt.UserRole."""
    tbl.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        chk = QTableWidgetItem("")
        chk.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled | Qt.ItemIsSelectable)
        chk.setCheckState(Qt.Unchecked)
        if row_ids and r_idx < len(row_ids):
            chk.setData(Qt.UserRole, row_ids[r_idx])
        tbl.setItem(r_idx, 0, chk)
        for c_idx, val in enumerate(row):
            text = "Unavailable" if val is None or val == "" else str(val)
            item = QTableWidgetItem(text)
            if color_col is not None and (c_idx + 1) == color_col:
                item.setForeground(QColor(_sev_color(text)))
            tbl.setItem(r_idx, c_idx + 1, item)


def _set_all_row_checks(tbl: QTableWidget, checked: bool) -> None:
    state = Qt.Checked if checked else Qt.Unchecked
    for r in range(tbl.rowCount()):
        item = tbl.item(r, 0)
        if item is not None:
            item.setCheckState(state)


def _checked_or_selected_ids(tbl: QTableWidget) -> list[str]:
    """Return ticked row IDs if any checkboxes are checked; otherwise all highlighted (Ctrl/Shift) rows."""
    checked_ids: list[str] = []
    for r in range(tbl.rowCount()):
        item = tbl.item(r, 0)
        if item is not None and item.checkState() == Qt.Checked:
            uid = item.data(Qt.UserRole)
            if uid:
                checked_ids.append(str(uid))
    if checked_ids:
        return checked_ids
    sel_ids: list[str] = []
    seen_rows: set[int] = set()
    for idx in tbl.selectedIndexes():
        r = idx.row()
        if r in seen_rows:
            continue
        seen_rows.add(r)
        item = tbl.item(r, 0)
        if item is not None:
            uid = item.data(Qt.UserRole)
            if uid:
                sel_ids.append(str(uid))
    return sel_ids


def _page_header(title: str, subtitle: str) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 6)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("PageTitle")
    s = QLabel(subtitle)
    s.setObjectName("PageSub")
    s.setWordWrap(True)
    lay.addWidget(t)
    lay.addWidget(s)
    return w


class _ScanWorker(QObject):
    finished = Signal(dict)
    failed = Signal(str)

    def __init__(self, agent: MonitoringAgent) -> None:
        super().__init__()
        self.agent = agent

    def run(self) -> None:
        try:
            res = self.agent.run_once()
            self.finished.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(
        self,
        cfg: AppConfig,
        db: Database,
        agent: MonitoringAgent,
        audit: AuditLogger,
        signing_keys: tuple[bytes, bytes] | None = None,
        auto_scan: bool = True,
        security_runtime: Optional[SecurityRuntime] = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.db = db
        self.agent = agent
        self.audit = audit
        priv, pub = signing_keys if signing_keys else (None, None)
        self.baselines = BaselineManager(db, audit=audit, signing_private_pem=priv, signing_public_pem=pub)
        self.infra = InfrastructureManager(db, audit=audit)
        self.firmware = FirmwareVerificationEngine(db, stale_days=cfg.firmware_stale_days)
        self.inspections = PhysicalInspectionManager(db, audit=audit)
        self.rules = RuleEngine(db)
        self.anomalies = AnomalyEngine(db)
        self.sessions = SessionManager(db)
        self.reports = ReportGenerator(db, cfg.reports_path, organization=cfg.organization)
        self.certs = CertificateManager(cfg.certs_path)
        self.enrollment = EnrollmentManager(db, self.certs)
        self.sec = security_runtime or SecurityRuntime(cfg, db, audit, endpoint_id=cfg.endpoint_name)
        self._scan_thread: Optional[QThread] = None
        self._scan_worker: Optional[_ScanWorker] = None
        self._search_filter = ""

        self.setWindowTitle(f"{__app_name__} v{__version__} — {__organization__}")
        self.resize(1380, 820)
        self.setMinimumSize(1100, 680)

        self._build_ui()
        self.apply_theme(cfg.theme)
        self._setup_tray()
        self.refresh_all()

        # RC18: Live 2-second UI refresh on Dashboard & Live Monitoring only (zero WMI scan overhead,
        # and never wipes checkboxes while the user is selecting rows in Alerts or Device Approvals!)
        self._auto_timer = QTimer(self)
        self._auto_timer.timeout.connect(self._auto_refresh_live_views)
        self._auto_timer.start(2000)

        if auto_scan:
            QTimer.singleShot(250, self.trigger_scan)

    # ---------- UI SHELL ----------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Two-row responsive Top Bar (prevents overlap at 1366x768, 1920x1080, and 125% scaling)
        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setMinimumHeight(86)
        tb_outer = QVBoxLayout(topbar)
        tb_outer.setContentsMargins(12, 6, 12, 6)
        tb_outer.setSpacing(6)

        tb_row1 = QHBoxLayout()
        tb_row1.setSpacing(10)

        brand_box = QVBoxLayout()
        brand_box.setSpacing(0)
        b_title = QLabel(f"{__app_name__}")
        b_title.setObjectName("BrandTitle")
        b_sub = QLabel(f"{__organization__}  |  Internal Security Operations")
        b_sub.setObjectName("BrandSub")
        brand_box.addWidget(b_title)
        brand_box.addWidget(b_sub)
        tb_row1.addLayout(brand_box)

        tb_row1.addStretch(1)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search device, serial, MAC, IP, event...")
        self.search_box.setMinimumWidth(180)
        self.search_box.setMaximumWidth(400)
        self.search_box.textChanged.connect(self._on_search_changed)
        tb_row1.addWidget(self.search_box, 1)

        self.btn_login = QPushButton("Sign In / Lock")
        self.btn_login.clicked.connect(self._open_login_or_lock)
        tb_row1.addWidget(self.btn_login)

        self.btn_setup = QPushButton("Security Setup")
        self.btn_setup.clicked.connect(self._open_setup_wizard)
        tb_row1.addWidget(self.btn_setup)

        self.btn_scan = QPushButton("Scan Now")
        self.btn_scan.setObjectName("PrimaryBtn")
        self.btn_scan.clicked.connect(self.trigger_scan)
        tb_row1.addWidget(self.btn_scan)

        self.btn_theme = QPushButton("Light / Dark")
        self.btn_theme.clicked.connect(self.toggle_theme)
        tb_row1.addWidget(self.btn_theme)

        tb_outer.addLayout(tb_row1)

        tb_row2 = QHBoxLayout()
        tb_row2.setSpacing(8)
        self.badge_endpoint = StatusBadge(self.cfg.endpoint_name, "#38BDF8")
        self.badge_status = StatusBadge("INITIALIZING", "#94A3B8")
        self.badge_offline = StatusBadge("OFFLINE MODE", "#22C55E")
        self.badge_admin = StatusBadge(self.cfg.current_admin, "#94A3B8")
        self.lbl_collector_coverage = QLabel("Coverage: No scan data")
        self.lbl_collector_coverage.setStyleSheet("font-size: 11px; color: #94A3B8;")
        tb_row2.addWidget(self.badge_endpoint)
        tb_row2.addWidget(self.badge_status)
        tb_row2.addWidget(self.badge_offline)
        tb_row2.addWidget(self.badge_admin)
        tb_row2.addSpacing(8)
        tb_row2.addWidget(self.lbl_collector_coverage)
        tb_row2.addStretch(1)
        tb_outer.addLayout(tb_row2)

        outer.addWidget(topbar)

        # Body: Sidebar + Stacked Pages
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(4, 6, 4, 6)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        self.nav_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav_list.addItems(SIDEBAR_MODULES)
        self.nav_list.currentRowChanged.connect(self._on_nav_changed)
        sb_lay.addWidget(self.nav_list)
        body.addWidget(sidebar)

        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)

        # Build all 22 pages
        self.stack.addWidget(self._build_dashboard_page())         # 0
        self.stack.addWidget(self._build_live_page())              # 1
        self.stack.addWidget(self._build_hardware_page())          # 2
        self.stack.addWidget(self._build_usb_page())               # 3
        self.stack.addWidget(self._build_network_page())           # 4
        self.stack.addWidget(self._build_router_page())            # 5
        self.stack.addWidget(self._build_switch_ap_page())         # 6
        self.stack.addWidget(self._build_firmware_page())          # 7
        self.stack.addWidget(self._build_hw_integrity_page())      # 8
        self.stack.addWidget(self._build_baselines_page())         # 9
        self.stack.addWidget(self._build_bluetooth_page())         # 10
        self.stack.addWidget(self._build_inspections_page())       # 11
        self.stack.addWidget(self._build_alerts_page())            # 12
        self.stack.addWidget(self._build_investigations_page())    # 13
        self.stack.addWidget(self._build_approvals_page())         # 14
        self.stack.addWidget(self._build_policies_page())          # 15
        self.stack.addWidget(self._build_events_page())            # 16
        self.stack.addWidget(self._build_endpoints_page())         # 17
        self.stack.addWidget(self._build_reports_page())           # 18
        self.stack.addWidget(self._build_health_page())            # 19
        self.stack.addWidget(self._build_settings_page())          # 20
        self.stack.addWidget(self._build_about_page())             # 21

        self.nav_list.setCurrentRow(0)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready — Read-only offline monitoring initialized. Missing evidence is never reported as secure.")

    def _setup_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = None
            return
        self.tray = QSystemTrayIcon(self)
        self.tray.setToolTip(f"{__app_name__} v{__version__}")
        menu = QMenu()
        act_show = QAction("Open Console", self)
        act_show.triggered.connect(self.showNormal)
        act_scan = QAction("Run Hardware Scan", self)
        act_scan.triggered.connect(self.trigger_scan)
        act_quit = QAction("Quit", self)
        act_quit.triggered.connect(QApplication.quit)
        menu.addAction(act_show)
        menu.addAction(act_scan)
        menu.addSeparator()
        menu.addAction(act_quit)
        self.tray.setContextMenu(menu)
        self.tray.show()

    def apply_theme(self, theme: str) -> None:
        self.cfg.theme = "light" if theme == "light" else "dark"
        self.setStyleSheet(build_stylesheet(self.cfg.theme))

    def toggle_theme(self) -> None:
        self.apply_theme("light" if self.cfg.theme == "dark" else "dark")
        save_config(self.cfg)

    def closeEvent(self, event) -> None:  # noqa: N802
        """Stop timers, background scan thread, and tray cleanly before DB closes."""
        if hasattr(self, "_auto_timer") and self._auto_timer.isActive():
            self._auto_timer.stop()
        if self._scan_thread is not None and self._scan_thread.isRunning():
            self._scan_thread.quit()
            self._scan_thread.wait(2000)
        if getattr(self, "tray", None) is not None:
            self.tray.hide()
        super().closeEvent(event)

    def _auto_refresh_live_views(self) -> None:
        if self.stack.currentIndex() in (0, 1):
            self.refresh_current_page()

    def _on_nav_changed(self, idx: int) -> None:
        if 0 <= idx < self.stack.count():
            self.stack.setCurrentIndex(idx)
            self.refresh_current_page()

    def _on_search_changed(self, text: str) -> None:
        self._search_filter = text.strip().lower()
        self.refresh_current_page()

    # ---------- BACKGROUND SCAN ----------
    def trigger_scan(self) -> None:
        if self._scan_thread is not None and self._scan_thread.isRunning():
            return
        self.btn_scan.setEnabled(False)
        self.badge_status.set_badge("SCANNING...", "#F59E0B")
        self.status_bar.showMessage("Running read-only hardware & network neighbor scan...")
        self._scan_thread = QThread()
        self._scan_worker = _ScanWorker(self.agent)
        self._scan_worker.moveToThread(self._scan_thread)
        self._scan_thread.started.connect(self._scan_worker.run)
        self._scan_worker.finished.connect(self._on_scan_finished)
        self._scan_worker.failed.connect(self._on_scan_failed)
        self._scan_thread.start()

    def _on_scan_finished(self, res: dict[str, Any]) -> None:
        if self._scan_thread:
            self._scan_thread.quit()
            self._scan_thread.wait(2000)
        self.btn_scan.setEnabled(True)
        gaps = res.get("unavailable_sources") or {}
        if gaps:
            self.badge_status.set_badge(f"PARTIAL ({len(gaps)} GAP)", "#F59E0B")
        else:
            self.badge_status.set_badge("MONITORING", "#22C55E")
        self.status_bar.showMessage(
            f"Scan complete: {res.get('devices', 0)} devices, {res.get('neighbors', 0)} neighbors, "
            f"{res.get('events', 0)} new events, {res.get('alerts', 0)} alerts, {len(gaps)} unavailable source(s)."
        )
        self.refresh_all()

    def _on_scan_failed(self, err: str) -> None:
        if self._scan_thread:
            self._scan_thread.quit()
            self._scan_thread.wait(2000)
        self.btn_scan.setEnabled(True)
        self.badge_status.set_badge("DEGRADED", "#EF4444")
        self.status_bar.showMessage(f"Scan error: {err}")

    # ---------- PAGE BUILDERS ----------
    def _wrap_page(self, title: str, subtitle: str) -> tuple[QWidget, QVBoxLayout]:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 8, 14, 8)
        lay.setSpacing(6)
        lay.addWidget(_page_header(title, subtitle))
        return w, lay

    def _build_dashboard_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Security Operations Dashboard",
            "Live offline integrity overview. Unavailable sources are never reported as secure.",
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(6)
        self.cards: dict[str, SummaryCard] = {
            "total_hw": SummaryCard("Physical Hardware", "0", "#38BDF8", "View inventory"),
            "usb": SummaryCard("External USB", "0", "#38BDF8", "View USB devices"),
            "network": SummaryCard("Network Assets", "0", "#38BDF8", "LAN assets"),
            "routers": SummaryCard("Managed Routers", "0", "#38BDF8", "Routers"),
            "switches": SummaryCard("Switches & APs", "0", "#38BDF8", "Switches/APs"),
            "approved": SummaryCard("Approved Devices", "0", "#22C55E", "Approvals"),
            "unapproved": SummaryCard("Unapproved", "0", "#F59E0B", "Needs review"),
            "open_alerts": SummaryCard("Open Alerts", "0", "#EF4444", "Investigate"),
            "cfg_changes": SummaryCard("Config Changes", "0", "#EF4444", "Config drift"),
            "fw_unverified": SummaryCard("Unverified FW", "0", "#F59E0B", "Verify firmware"),
            "insp_pending": SummaryCard("Inspections", "0", "#F59E0B", "Pending"),
            "coverage": SummaryCard("Coverage", "N/A", "#22C55E", "Health center"),
        }
        card_nav = {
            "total_hw": 2,
            "usb": 3,
            "network": 4,
            "routers": 5,
            "switches": 6,
            "approved": 14,
            "unapproved": 14,
            "open_alerts": 12,
            "cfg_changes": 5,
            "fw_unverified": 7,
            "insp_pending": 11,
            "coverage": 19,
        }
        keys = list(self.cards.keys())
        for idx, k in enumerate(keys):
            card = self.cards[k]
            card.set_clickable(True)
            card.setToolTip("Click to open this module")
            target_idx = card_nav[k]
            card.clicked.connect(lambda _ti=target_idx: self.nav_list.setCurrentRow(_ti))
            grid.addWidget(card, idx // 6, idx % 6)
        lay.addLayout(grid)

        charts_row = QHBoxLayout()
        charts_row.setSpacing(8)
        self.chart_categories = MiniBarChart("Device Categories (Physical)")
        self.chart_alerts = MiniBarChart("Open Alerts by Severity")
        charts_row.addWidget(self.chart_categories, 1)
        charts_row.addWidget(self.chart_alerts, 1)
        lay.addLayout(charts_row)

        ev_bar = QHBoxLayout()
        lbl = QLabel("Live Security Activity (Recent Events)")
        lbl.setStyleSheet("font-weight: 700; font-size: 13px; color: #38BDF8;")
        ev_bar.addWidget(lbl)
        ev_bar.addStretch(1)
        self.chk_dash_hide_noise = QCheckBox("Hide bus-change noise")
        self.chk_dash_hide_noise.setChecked(True)
        self.chk_dash_hide_noise.toggled.connect(lambda: self._refresh_dashboard())
        ev_bar.addWidget(self.chk_dash_hide_noise)
        b_open_live = QPushButton("Open Live Monitoring")
        b_open_live.clicked.connect(lambda: self.nav_list.setCurrentRow(1))
        ev_bar.addWidget(b_open_live)
        lay.addLayout(ev_bar)

        self.tbl_dash_events = _make_table(["Time", "Event", "Asset / Device", "Severity", "Certainty", "Summary"])
        self.tbl_dash_events.setMinimumHeight(180)
        self.tbl_dash_events.setColumnWidth(0, 144)
        self.tbl_dash_events.setColumnWidth(1, 124)
        self.tbl_dash_events.setColumnWidth(2, 195)
        self.tbl_dash_events.setColumnWidth(3, 98)
        self.tbl_dash_events.setColumnWidth(4, 106)
        self.tbl_dash_events.verticalHeader().setDefaultSectionSize(22)
        self.tbl_dash_events.doubleClicked.connect(lambda: self._show_event_detail_popup(self.tbl_dash_events))
        lay.addWidget(self.tbl_dash_events, 2)
        return page

    def _build_live_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Live Monitoring",
            "Native OS notifications + TwoStageEventPipeline + periodic reconciliation. (15s UI refresh only updates tables.)",
        )
        bar = QHBoxLayout()
        self.lbl_live_mode = QLabel("Mode: checking...")
        self.lbl_live_mode.setStyleSheet("font-weight: 700; color: #38BDF8;")
        b_acc = QPushButton("Open Hardware Acceptance Wizard")
        b_acc.setObjectName("PrimaryBtn")
        b_acc.clicked.connect(self._open_acceptance_wizard)
        b_scan = QPushButton("Run Immediate Scan")
        b_scan.clicked.connect(self.trigger_scan)
        b_ref = QPushButton("Refresh Feed")
        bar.addWidget(self.lbl_live_mode, 1)
        bar.addWidget(b_acc)
        b_ref.clicked.connect(self.refresh_current_page)
        bar.addWidget(b_scan)
        bar.addWidget(b_ref)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_live = _make_table(["Timestamp", "Event Type", "Asset", "Severity", "Certainty", "Source", "Summary"])
        lay.addWidget(self.tbl_live, 1)
        return page

    def _build_hardware_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Hardware Inventory",
            "Shows real physical hardware by default (hiding Windows sub-interfaces & duplicate listener paths). Switch to Expert view to see everything. Double-click any row for its 12-tab Passport.",
        )
        bar = QHBoxLayout()
        bar.addWidget(QLabel("View:"))
        self.cmb_hw_view = QComboBox()
        self.cmb_hw_view.addItems(["Physical Devices Only (Recommended)", "All Windows PnP Entries (Expert)"])
        self.cmb_hw_view.currentIndexChanged.connect(lambda: self._refresh_hardware())
        bar.addWidget(self.cmb_hw_view)
        b_clean = QPushButton("Clean Misclassified Labels")
        b_clean.clicked.connect(self._clean_device_labels)
        bar.addWidget(b_clean)
        self.lbl_hw_summary = QLabel("")
        self.lbl_hw_summary.setStyleSheet("color: #94A3B8; font-size: 11px;")
        bar.addWidget(self.lbl_hw_summary, 1)
        lay.addLayout(bar)
        self.tbl_hw = _make_table(["Name", "Role", "Category", "Bus", "Manufacturer", "Serial / ID", "Connected", "Approval", "Why Listed"])
        self.tbl_hw.setColumnWidth(0, 190)
        self.tbl_hw.setColumnWidth(1, 130)
        self.tbl_hw.setColumnWidth(2, 145)
        self.tbl_hw.setColumnWidth(3, 68)
        self.tbl_hw.setColumnWidth(4, 110)
        self.tbl_hw.setColumnWidth(5, 165)
        self.tbl_hw.setColumnWidth(6, 76)
        self.tbl_hw.setColumnWidth(7, 88)
        self.tbl_hw.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tbl_hw.customContextMenuRequested.connect(lambda pos: self._device_context_menu(self.tbl_hw, pos))
        self.tbl_hw.doubleClicked.connect(lambda: self._open_selected_device(self.tbl_hw))
        lay.addWidget(self.tbl_hw, 1)
        return page

    def _build_usb_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "USB Security",
            "External plugged-in USB peripherals are shown first so one wireless dongle doesn't appear as 13 separate devices. Switch view to inspect internal USB hubs, cameras, or sub-interfaces.",
        )
        bar = QHBoxLayout()
        bar.addWidget(QLabel("View:"))
        self.cmb_usb_view = QComboBox()
        self.cmb_usb_view.addItems([
            "External Plugged-in USB Only",
            "Physical USB (External + Internal)",
            "All USB / HID Interfaces (Expert)",
        ])
        self.cmb_usb_view.currentIndexChanged.connect(lambda: self._refresh_usb())
        bar.addWidget(self.cmb_usb_view)
        b_clean = QPushButton("Clean Misclassified Labels")
        b_clean.clicked.connect(self._clean_device_labels)
        bar.addWidget(b_clean)
        self.lbl_usb_summary = QLabel("")
        self.lbl_usb_summary.setStyleSheet("color: #94A3B8; font-size: 11px;")
        bar.addWidget(self.lbl_usb_summary, 1)
        lay.addLayout(bar)
        self.tbl_usb = _make_table(["Name", "Role", "Category", "VID:PID", "Serial", "Connected", "Approval", "Last Observed", "Why Listed"])
        self.tbl_usb.setColumnWidth(0, 195)
        self.tbl_usb.setColumnWidth(1, 138)
        self.tbl_usb.setColumnWidth(2, 150)
        self.tbl_usb.setColumnWidth(3, 86)
        self.tbl_usb.setColumnWidth(4, 130)
        self.tbl_usb.setColumnWidth(5, 80)
        self.tbl_usb.setColumnWidth(6, 90)
        self.tbl_usb.setColumnWidth(7, 138)
        self.tbl_usb.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tbl_usb.customContextMenuRequested.connect(lambda pos: self._device_context_menu(self.tbl_usb, pos))
        self.tbl_usb.doubleClicked.connect(lambda: self._open_selected_device(self.tbl_usb))
        lay.addWidget(self.tbl_usb, 1)
        return page

    def _build_network_page(self) -> QWidget:
        from PySide6.QtWidgets import QSplitter
        page, lay = self._wrap_page(
            "Network Inventory & 3D Device Relationship Map",
            "LAN neighbors below come from your Windows ARP table (other devices on your router's LAN/Wi-Fi, not laptop cards). Drag the divider to expand the 3D map!",
        )
        splitter = QSplitter(Qt.Vertical)
        self.tbl_net = _make_table(["IP Address", "MAC Address", "Vendor (Offline OUI)", "State", "Randomized MAC", "Virtual", "Source", "Last Observed"])
        self.tbl_net.setMinimumHeight(105)
        self.tbl_net.setColumnWidth(0, 125)
        self.tbl_net.setColumnWidth(1, 145)
        self.tbl_net.setColumnWidth(2, 130)
        self.tbl_net.setColumnWidth(3, 135)
        self.tbl_net.setColumnWidth(4, 112)
        self.tbl_net.setColumnWidth(5, 65)
        self.tbl_net.setColumnWidth(6, 130)
        splitter.addWidget(self.tbl_net)
        self.rel_map = DeviceRelationshipMapWidget()
        splitter.addWidget(self.rel_map)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([130, 440])
        lay.addWidget(splitter, 1)
        return page

    def _build_router_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Router Security & Golden Configuration Diff",
            "Offline JSON/XML/plain-text/CSV import with automatic secret redaction, dynamic field stripping, and ordered comparison.",
        )
        actions = QHBoxLayout()
        b_add = QPushButton("Register Router")
        b_add.clicked.connect(lambda: self._register_infra("router"))
        b_base = QPushButton("Import Golden Baseline")
        b_base.setObjectName("SuccessBtn")
        b_base.clicked.connect(lambda: self._import_infra_config(set_as_baseline=True))
        b_cur = QPushButton("Import & Compare Snapshot")
        b_cur.setObjectName("PrimaryBtn")
        b_cur.clicked.connect(lambda: self._import_infra_config(set_as_baseline=False))
        actions.addWidget(b_add)
        actions.addWidget(b_base)
        actions.addWidget(b_cur)
        actions.addStretch()
        lay.addLayout(actions)

        self.tbl_routers = _make_table(["Name", "Manufacturer", "Model", "Mgmt IP", "Firmware", "Config Integrity", "Firmware Evidence", "Last Verified"])
        lay.addWidget(self.tbl_routers)

        lbl = QLabel("Configuration Comparison Differences (Secrets Redacted)")
        lbl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(lbl)
        self.tbl_router_diffs = _make_table(["Parameter", "Approved Value", "Current Value", "Category", "Severity", "Scope", "Observed At"])
        lay.addWidget(self.tbl_router_diffs, 1)
        albl = QLabel("Supported Vendor Adapter Matrix (14 Adapters — Honest Status)")
        albl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(albl)
        self.tbl_adapters = _make_table(["Manufacturer", "Adapter ID", "Priority", "Support Status", "Formats"])
        caps = list_adapter_capabilities()
        _populate_table(self.tbl_adapters, [[c["manufacturer"], c["adapter_id"], f"P{c['priority']}", c["support_status"], ", ".join(c["formats"])] for c in caps])
        self.tbl_adapters.setMaximumHeight(165)
        lay.addWidget(self.tbl_adapters)
        return page

    def _build_switch_ap_page(self) -> QWidget:
        page, lay = self._wrap_page("Switch & Access Points", "Managed switches, wireless APs, firewalls, modems, and authorized infrastructure.")
        actions = QHBoxLayout()
        b_sw = QPushButton("Register Switch")
        b_sw.clicked.connect(lambda: self._register_infra("switch"))
        b_ap = QPushButton("Register Access Point")
        b_ap.clicked.connect(lambda: self._register_infra("access_point"))
        actions.addWidget(b_sw)
        actions.addWidget(b_ap)
        actions.addStretch()
        lay.addLayout(actions)
        self.tbl_sw_ap = _make_table(["Name", "Type", "Manufacturer", "Model", "Mgmt IP", "Firmware", "Config Status", "Last Verified"])
        lay.addWidget(self.tbl_sw_ap, 1)
        return page

    def _build_firmware_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Firmware Integrity & Trust Center",
            "Verifying a downloaded reference package does NOT verify firmware installed on a device. Version match alone does NOT prove authenticity.",
        )
        bar = QHBoxLayout()
        b_imp = QPushButton("Import Reference Package (SHA-256)")
        b_imp.setObjectName("PrimaryBtn")
        b_imp.clicked.connect(self._import_firmware_ref)
        bar.addWidget(b_imp)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_fw = _make_table(["Device", "Class", "Installed Version", "Approved Version", "Status", "Evidence Source", "Last Checked"])
        lay.addWidget(self.tbl_fw, 1)
        lbl = QLabel("Imported Reference Files")
        lbl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(lbl)
        self.tbl_fw_refs = _make_table(["Filename", "Version", "SHA-256 Digest", "Signature Status", "Imported By", "Imported At"])
        lay.addWidget(self.tbl_fw_refs)
        return page

    def _build_hw_integrity_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Hardware Integrity Matrix & 3-Axis Trust Assessment",
            "Separates Risk Score, Evidence Confidence, and Verification Coverage. Never marks unverified components as secure.",
        )
        bar = QHBoxLayout()
        b_cmp = QPushButton("Evaluate Hardware Integrity Matrix")
        b_cmp.setObjectName("PrimaryBtn")
        b_cmp.clicked.connect(self._run_baseline_comparison)
        bar.addWidget(b_cmp)
        bar.addStretch()
        lay.addLayout(bar)
        self.lbl_drift_summary = QLabel("Click 'Evaluate Hardware Integrity Matrix' to compare current hardware against the approved baseline.")
        self.lbl_drift_summary.setObjectName("PageSub")
        lay.addWidget(self.lbl_drift_summary)
        self.tbl_matrix = _make_table(["Component", "Approved Ref", "Current", "Difference", "Confidence", "Verification Status", "Recommended Response"])
        lay.addWidget(self.tbl_matrix, 1)
        dlbl = QLabel("Detailed Device-Level Baseline Differences")
        dlbl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(dlbl)
        self.tbl_drift = _make_table(["Device", "Class", "Category", "Field", "Baseline Value", "Current Value", "Severity"])
        lay.addWidget(self.tbl_drift, 1)
        return page

    def _build_baselines_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Trusted Hardware Baselines",
            "Initial observations never automatically become trusted. Explicit administrator approval creates a signed, versioned baseline.",
        )
        bar = QHBoxLayout()
        b_app = QPushButton("Approve Current Endpoint as Baseline")
        b_app.setObjectName("SuccessBtn")
        b_app.clicked.connect(self._approve_endpoint_baseline)
        b_ver = QPushButton("Verify Selected Baseline Digest & Signature")
        b_ver.setObjectName("PrimaryBtn")
        b_ver.clicked.connect(self._verify_selected_baseline)
        b_res = QPushButton("Restore Selected Version")
        b_res.clicked.connect(self._restore_selected_baseline)
        bar.addWidget(b_app)
        bar.addWidget(b_ver)
        bar.addWidget(b_res)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_baselines = _make_table(["Asset", "Type", "Category", "Version", "Active", "Approved By", "Approved At", "SHA-256 Digest"])
        lay.addWidget(self.tbl_baselines, 1)
        return page

    def _build_bluetooth_page(self) -> QWidget:
        page, lay = self._wrap_page("Bluetooth Security", "Observable Bluetooth adapters and peripherals.")
        self.tbl_bt = _make_table(["Name", "Class", "Manufacturer", "Instance ID", "Connected", "Approval", "Last Observed"])
        lay.addWidget(self.tbl_bt, 1)
        return page

    def _build_inspections_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Physical Inspections",
            "Track tamper-evident seal numbers, asset tags, locations, inspectors, and physical examination outcomes.",
        )
        bar = QHBoxLayout()
        b_new = QPushButton("New Physical Inspection Record")
        b_new.setObjectName("PrimaryBtn")
        b_new.clicked.connect(self._create_inspection)
        b_att = QPushButton("Attach Photo / Evidence (SHA-256)")
        b_att.clicked.connect(self._attach_inspection_evidence)
        b_upd = QPushButton("Update Selected Status")
        b_upd.clicked.connect(self._update_inspection_status)
        bar.addWidget(b_new)
        bar.addWidget(b_att)
        bar.addWidget(b_upd)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_insp = _make_table(["Asset Tag", "Location", "Seal #", "Inspector", "Status", "Date", "Notes"])
        lay.addWidget(self.tbl_insp, 1)
        return page

    def _build_alerts_page(self) -> QWidget:
        page, lay = self._wrap_page("Security Alerts", "Tick checkboxes (or Ctrl/Shift-click) to acknowledge or resolve multiple alerts at once.")
        bar = QHBoxLayout()
        b_all = QPushButton("Select All")
        b_all.clicked.connect(lambda: _set_all_row_checks(self.tbl_alerts, True))
        b_clr = QPushButton("Clear")
        b_clr.clicked.connect(lambda: _set_all_row_checks(self.tbl_alerts, False))
        b_ack = QPushButton("Acknowledge Selected")
        b_ack.clicked.connect(lambda: self._update_alert_status("acknowledged"))
        b_res = QPushButton("Resolve Selected")
        b_res.setObjectName("SuccessBtn")
        b_res.clicked.connect(lambda: self._update_alert_status("resolved"))
        b_res_low = QPushButton("Resolve All Low/Info")
        b_res_low.clicked.connect(self._resolve_low_info_alerts)
        b_inv = QPushButton("Open Investigation Case")
        b_inv.setObjectName("PrimaryBtn")
        b_inv.clicked.connect(self._alert_to_case)
        bar.addWidget(b_all)
        bar.addWidget(b_clr)
        bar.addWidget(b_ack)
        bar.addWidget(b_res)
        bar.addWidget(b_res_low)
        bar.addWidget(b_inv)
        bar.addSpacing(8)
        bar.addWidget(QLabel("Show:"))
        self.cmb_alert_filter = QComboBox()
        self.cmb_alert_filter.addItems([
            "Open Alerts Only",
            "Acknowledged",
            "Resolved / History",
            "All Alerts",
        ])
        self.cmb_alert_filter.currentIndexChanged.connect(lambda: self._refresh_alerts())
        bar.addWidget(self.cmb_alert_filter)
        self.lbl_alerts_summary = QLabel("")
        self.lbl_alerts_summary.setStyleSheet("color: #94A3B8; font-size: 11px;")
        bar.addWidget(self.lbl_alerts_summary, 1)
        lay.addLayout(bar)
        self.tbl_alerts = _make_table(["✓", "Time", "Rule", "Severity", "Risk", "Conf", "Asset", "Title", "Status", "Source"])
        self.tbl_alerts.setSelectionMode(QTableWidget.ExtendedSelection)
        self.tbl_alerts.setColumnWidth(0, 34)
        self.tbl_alerts.setColumnWidth(1, 138)
        self.tbl_alerts.setColumnWidth(2, 72)
        self.tbl_alerts.setColumnWidth(3, 94)
        self.tbl_alerts.setColumnWidth(4, 48)
        self.tbl_alerts.setColumnWidth(5, 58)
        self.tbl_alerts.setColumnWidth(6, 165)
        self.tbl_alerts.setColumnWidth(7, 210)
        self.tbl_alerts.setColumnWidth(8, 92)
        lay.addWidget(self.tbl_alerts, 1)
        return page

    def _build_investigations_page(self) -> QWidget:
        page, lay = self._wrap_page("Investigation Center", "Manage incident cases, comments, and workflow statuses.")
        bar = QHBoxLayout()
        b_new = QPushButton("Create Case")
        b_new.setObjectName("PrimaryBtn")
        b_new.clicked.connect(self._create_case)
        b_st = QPushButton("Change Status")
        b_st.clicked.connect(self._update_case_status)
        bar.addWidget(b_new)
        bar.addWidget(b_st)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_cases = _make_table(["Title", "Asset", "Severity", "Status", "Assigned To", "Created", "Summary"])
        lay.addWidget(self.tbl_cases, 1)
        return page

    def _build_approvals_page(self) -> QWidget:
        page, lay = self._wrap_page("Device Approvals", "Tick checkboxes (or Ctrl/Shift-click) to approve, restrict, or reset multiple devices at once. Duplicate raw paths are hidden by default.")
        bar = QHBoxLayout()
        b_all = QPushButton("Select All")
        b_all.clicked.connect(lambda: _set_all_row_checks(self.tbl_approvals, True))
        b_clr = QPushButton("Clear")
        b_clr.clicked.connect(lambda: _set_all_row_checks(self.tbl_approvals, False))
        b_app = QPushButton("Approve Selected")
        b_app.setObjectName("SuccessBtn")
        b_app.clicked.connect(lambda: self._set_device_approval("approved"))
        b_res = QPushButton("Restrict Selected")
        b_res.setObjectName("DangerBtn")
        b_res.clicked.connect(lambda: self._set_device_approval("restricted"))
        b_un = QPushButton("Mark Unreviewed")
        b_un.clicked.connect(lambda: self._set_device_approval("unreviewed"))
        bar.addWidget(b_all)
        bar.addWidget(b_clr)
        bar.addWidget(b_app)
        bar.addWidget(b_res)
        bar.addWidget(b_un)
        bar.addSpacing(8)
        bar.addWidget(QLabel("View:"))
        self.cmb_appr_view = QComboBox()
        self.cmb_appr_view.addItems(["Physical Devices Only", "All Windows PnP (Expert)"])
        self.cmb_appr_view.currentIndexChanged.connect(lambda: self._refresh_approvals())
        bar.addWidget(self.cmb_appr_view)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_approvals = _make_table(["✓", "Name", "Role", "Category", "Bus", "Connected", "Serial / ID", "Approval", "Last Observed"])
        self.tbl_approvals.setSelectionMode(QTableWidget.ExtendedSelection)
        self.tbl_approvals.setColumnWidth(0, 34)
        self.tbl_approvals.setColumnWidth(1, 190)
        self.tbl_approvals.setColumnWidth(2, 128)
        self.tbl_approvals.setColumnWidth(3, 140)
        self.tbl_approvals.setColumnWidth(4, 64)
        self.tbl_approvals.setColumnWidth(5, 74)
        self.tbl_approvals.setColumnWidth(6, 185)
        self.tbl_approvals.setColumnWidth(7, 92)
        lay.addWidget(self.tbl_approvals, 1)
        return page

    def _build_policies_page(self) -> QWidget:
        page, lay = self._wrap_page("Security Policies (Declarative Rules Engine)", "52 default offline rules (HW/FW/RT/NET/SYS). Zero arbitrary Python execution.")
        bar = QHBoxLayout()
        b_tog = QPushButton("Enable / Disable Selected Rule")
        b_tog.setObjectName("PrimaryBtn")
        b_tog.clicked.connect(self._toggle_rule)
        bar.addWidget(b_tog)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_rules = _make_table(["Rule ID", "Display Name", "Severity", "Weight", "Scope", "Enabled", "Cooldown (s)", "Recommended Response"])
        lay.addWidget(self.tbl_rules, 1)
        return page

    def _build_events_page(self) -> QWidget:
        page, lay = self._wrap_page("Event History & Connection Timeline", "Indexed, tamper-evident UTC event log and filterable device connection sessions.")
        bar = QHBoxLayout()
        self.cmb_timeline_period = QComboBox()
        self.cmb_timeline_period.addItems(["all", "today", "yesterday", "7d", "30d"])
        self.cmb_timeline_period.currentTextChanged.connect(lambda: self._refresh_events())
        b_chk = QPushButton("Verify HMAC Event Chain")
        b_chk.setObjectName("PrimaryBtn")
        b_chk.clicked.connect(self._verify_event_chain)
        b_an = QPushButton("Run Offline Statistical Analysis (30d)")
        b_an.clicked.connect(self._run_anomaly_summary)
        bar.addWidget(QLabel("Timeline Period:"))
        bar.addWidget(self.cmb_timeline_period)
        bar.addWidget(b_chk)
        bar.addWidget(b_an)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_events = _make_table(["Timestamp", "Event Type", "Severity", "Certainty", "Asset", "Endpoint", "Source", "Summary"])
        lay.addWidget(self.tbl_events, 1)
        tlbl = QLabel("Hardware Connection Session Timeline")
        tlbl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(tlbl)
        self.tbl_sessions = _make_table(["Device", "Category", "Connected", "Disconnected", "Duration (s)", "Approval", "Risk", "Certainty", "Source"])
        lay.addWidget(self.tbl_sessions, 1)
        return page

    def _build_endpoints_page(self) -> QWidget:
        page, lay = self._wrap_page(
            "Endpoint Management (LAN mTLS)",
            "Standalone mode keeps no listening port open. Manage explicitly enrolled endpoint agents and certificates here.",
        )
        bar = QHBoxLayout()
        b_enr = QPushButton("Issue Enrollment Cert for Endpoint")
        b_enr.setObjectName("PrimaryBtn")
        b_enr.clicked.connect(self._enroll_endpoint)
        b_rev = QPushButton("Revoke Selected")
        b_rev.setObjectName("DangerBtn")
        b_rev.clicked.connect(self._revoke_endpoint)
        bar.addWidget(b_enr)
        bar.addWidget(b_rev)
        bar.addStretch()
        lay.addLayout(bar)
        self.tbl_endpoints = _make_table(["Endpoint ID", "Hostname", "OS", "Mode", "Health", "Coverage", "Last Seen"])
        lay.addWidget(self.tbl_endpoints)
        lbl = QLabel("Enrolled Agent Certificates")
        lbl.setStyleSheet("font-weight: 700; color: #38BDF8;")
        lay.addWidget(lbl)
        self.tbl_enrolled = _make_table(["Endpoint ID", "Hostname", "Cert Serial", "Status", "Enrolled At", "Last Heartbeat"])
        lay.addWidget(self.tbl_enrolled, 1)
        self.enterprise_panel = EnterpriseControlsWidget(self.sec, parent=page)
        lay.addWidget(self.enterprise_panel, 1)
        return page

    def _build_reports_page(self) -> QWidget:
        page, lay = self._wrap_page("Offline Reports", "Export branded PDF, CSV, JSON, or HTML reports with optional identifier redaction.")
        form_frame = QFrame()
        form_frame.setObjectName("Panel")
        fl = QHBoxLayout(form_frame)
        self.cmb_report_type = QComboBox()
        self.cmb_report_type.addItems([
            "executive_summary",
            "hardware_inventory",
            "network_inventory",
            "router_config",
            "firmware_integrity",
            "security_alerts",
        ])
        self.cmb_report_fmt = QComboBox()
        self.cmb_report_fmt.addItems(["pdf", "html", "csv", "json"])
        self.chk_redact = QCheckBox("Redact serial numbers & MAC addresses")
        b_gen = QPushButton("Generate Report")
        b_gen.setObjectName("PrimaryBtn")
        b_gen.clicked.connect(self._generate_report)
        fl.addWidget(QLabel("Report:"))
        fl.addWidget(self.cmb_report_type)
        fl.addWidget(QLabel("Format:"))
        fl.addWidget(self.cmb_report_fmt)
        fl.addWidget(self.chk_redact)
        fl.addWidget(b_gen)
        fl.addStretch()
        lay.addWidget(form_frame)
        self.tbl_reports = _make_table(["Generated At", "Type", "Format", "Redacted", "SHA-256", "Path"])
        lay.addWidget(self.tbl_reports, 1)
        return page

    def _build_health_page(self) -> QWidget:
        page, lay = self._wrap_page("System Health & Integrity", "Agent resource usage, SQLite integrity, HMAC hash chains, backups, and monitoring gaps.")
        bar = QHBoxLayout()
        b_int = QPushButton("Run DB & Audit Integrity Check")
        b_int.setObjectName("PrimaryBtn")
        b_int.clicked.connect(self._run_full_integrity_check)
        b_bak = QPushButton("Create Verified Backup")
        b_bak.setObjectName("SuccessBtn")
        b_bak.clicked.connect(self._create_backup)
        bar.addWidget(b_int)
        bar.addWidget(b_bak)
        bar.addStretch()
        lay.addLayout(bar)
        self.lbl_health_info = QLabel("Health metrics update on every scan.")
        self.lbl_health_info.setObjectName("Panel")
        self.lbl_health_info.setStyleSheet("padding: 12px;")
        self.lbl_health_info.setWordWrap(True)
        lay.addWidget(self.lbl_health_info)
        self.tbl_health = _make_table(["Reported At", "Endpoint", "Status", "CPU %", "Memory (MB)", "Queue", "Dropped", "Active Sources", "Unavailable Sources"])
        lay.addWidget(self.tbl_health, 1)
        self.security_center = SecurityCommandCenterWidget(self.sec, self.certs, self.enrollment, on_auth_change=self._update_auth_badge, parent=page)
        lay.addWidget(self.security_center, 2)
        return page

    def _build_settings_page(self) -> QWidget:
        page, lay = self._wrap_page("Settings", "Offline local preferences. No cloud or telemetry settings exist.")
        frame = QFrame()
        frame.setObjectName("Panel")
        form = QFormLayout(frame)
        form.setContentsMargins(18, 18, 18, 18)
        self.ed_org = QLineEdit(self.cfg.organization)
        self.ed_admin = QLineEdit(self.cfg.current_admin)
        self.cmb_theme = QComboBox()
        self.cmb_theme.addItems(["dark", "light"])
        self.cmb_theme.setCurrentText(self.cfg.theme)
        self.spn_poll = QSpinBox()
        self.spn_poll.setRange(10, 3600)
        self.spn_poll.setValue(self.cfg.inventory_poll_interval_sec)
        self.spn_ret = QSpinBox()
        self.spn_ret.setRange(7, 3650)
        self.spn_ret.setValue(self.cfg.retention_days)
        self.chk_lowres = QCheckBox("Low resource mode (recommended for HDD / Core i3 systems)")
        self.chk_lowres.setChecked(self.cfg.low_resource_mode)
        form.addRow("Organization:", self.ed_org)
        form.addRow("Current Administrator:", self.ed_admin)
        form.addRow("Theme:", self.cmb_theme)
        form.addRow("Poll Interval (seconds):", self.spn_poll)
        form.addRow("Retention (days):", self.spn_ret)
        form.addRow("Optimization:", self.chk_lowres)
        b_save = QPushButton("Save Settings")
        b_save.setObjectName("PrimaryBtn")
        b_save.clicked.connect(self._save_settings)
        form.addRow("", b_save)
        lay.addWidget(frame)
        lay.addStretch()
        return page

    def _build_about_page(self) -> QWidget:
        page, lay = self._wrap_page(f"About {__app_name__}", f"{__organization__}  |  Version {__version__}")
        txt = QTextEdit()
        txt.setReadOnly(True)
        txt.setHtml(f"""
        <h3 style="color:#38BDF8;">{__app_name__} v{__version__}</h3>
        <p><b>Organization:</b> {__organization__}</p>
        <p><b>Architecture:</b> Offline-first, read-only default, cross-platform Python + PySide6 Qt Widgets + SQLite WAL.</p>
        <p><b>Database Path:</b> <code>{self.cfg.db_path}</code></p>
        <h4 style="color:#F59E0B;">Realistic Detection Capabilities &amp; Limitations</h4>
        <ul>
          <li><b>High Feasibility:</b> Unauthorized USB drives, new USB keyboards, unexpected USB network adapters, changed RAM/SSD (when identifiers exposed), modified router configs (with authorized export), unexpected firmware version changes.</li>
          <li><b>Requires Independent Evidence:</b> Modified firmware retaining identical version numbers requires cryptographic measurements or hardware-backed attestation (TPM / signed boot chain).</li>
          <li><b>Outside Ordinary Software Visibility:</b> Completely passive hardware keyloggers, interposers exposing no digital interface, and hidden circuit-board implants require physical inspection or specialist examination.</li>
        </ul>
        <p><i>No telemetry, no external AI, no cloud dependency, and no automatic modification of infrastructure or firmware.</i></p>
        """)
        lay.addWidget(txt, 1)
        return page

    # ---------- REFRESH ----------
    def refresh_all(self) -> None:
        self._update_live_mode_label()
        self._refresh_dashboard()
        self.refresh_current_page()

    def refresh_current_page(self) -> None:
        self._update_live_mode_label()
        idx = self.stack.currentIndex()
        handlers = {
            0: self._refresh_dashboard,
            1: self._refresh_events_into_live,
            2: self._refresh_hardware,
            3: self._refresh_usb,
            4: self._refresh_network,
            5: self._refresh_routers,
            6: self._refresh_switches,
            7: self._refresh_firmware,
            9: self._refresh_baselines,
            10: self._refresh_bluetooth,
            11: self._refresh_inspections,
            12: self._refresh_alerts,
            13: self._refresh_cases,
            14: self._refresh_approvals,
            15: self._refresh_policies,
            16: self._refresh_events,
            17: self._refresh_endpoints,
            18: self._refresh_reports,
            19: self._refresh_health,
        }
        fn = handlers.get(idx)
        if fn:
            fn()

    def _matches(self, *vals: Any) -> bool:
        if not self._search_filter:
            return True
        hay = " ".join(str(v or "") for v in vals).lower()
        return self._search_filter in hay

    def _clean_device_labels(self) -> None:
        fixed = normalize_existing_device_labels(self.db)
        self.refresh_all()
        QMessageBox.information(
            self,
            "Labels Refreshed",
            f"Updated {fixed} misclassified hardware label(s) (ACPI keyboards/touchpads, HID sub-interfaces, and raw paths).\n\n"
            "No security events, sessions, or HMAC integrity chains were modified.",
        )

    def _refresh_dashboard(self) -> None:
        all_hw_rows = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices")]
        summ = compute_device_summary(all_hw_rows)
        annotated = annotate_devices(all_hw_rows)
        phys_connected = summ["physical_connected"]
        ext_usb = summ["external_usb_connected"]
        hidden_sub = summ["child_interfaces_connected"] + summ["duplicate_paths_connected"]
        net = self.db.fetch_scalar("SELECT COUNT(*) FROM network_assets")
        routers = self.db.fetch_scalar("SELECT COUNT(*) FROM managed_infrastructure WHERE asset_type = 'router'")
        switches = self.db.fetch_scalar("SELECT COUNT(*) FROM managed_infrastructure WHERE asset_type IN ('switch','access_point')")
        approved = sum(1 for d in annotated if d.get("approval_status") == "approved" and d["_role"] not in ("child_interface", "duplicate_path"))
        unapproved = sum(1 for d in annotated if d.get("connected") and d.get("approval_status") in ("unreviewed", "unknown") and d["_role"] not in ("child_interface", "duplicate_path"))
        open_al = self.db.fetch_scalar("SELECT COUNT(*) FROM security_alerts WHERE status = 'open'")
        cfg_ch = self.db.fetch_scalar("SELECT COUNT(*) FROM configuration_differences WHERE status = 'open'")
        fw_unv = self.db.fetch_scalar("SELECT COUNT(*) FROM firmware_inventory WHERE status != 'VERIFIED'")
        insp_p = self.db.fetch_scalar("SELECT COUNT(*) FROM physical_inspections WHERE status LIKE '%pending%'")

        # Derive badge, percentage & collector counts from the SAME endpoint & latest agent_health sample
        last_h = self.db.fetch_one(
            "SELECT reported_at, active_collectors_json, unavailable_collectors_json "
            "FROM agent_health WHERE endpoint_id = ? ORDER BY id DESC LIMIT 1",
            (self.cfg.endpoint_name,),
        )
        if last_h:
            act_list = json.loads(last_h["active_collectors_json"] or "[]")
            unav_list = json.loads(last_h["unavailable_collectors_json"] or "[]")
            act = len(act_list)
            unav = len(unav_list)
            pct = f"{int(round(act / max(1, act + unav) * 100))}%" if (act + unav) > 0 else "No data"
            cov_color = "#22C55E" if (act + unav > 0 and unav == 0) else ("#F59E0B" if unav > 0 else "#94A3B8")
            last_scan_str = format_local(last_h["reported_at"], self.cfg.timezone)
            tip = (
                f"Endpoint: {self.cfg.endpoint_name}\n"
                f"Last scan: {last_scan_str}\n"
                f"Active collectors ({act}): {', '.join(act_list) or 'None'}\n"
                f"Unavailable collectors ({unav}): {', '.join(unav_list) or 'None'}"
            )
            cov_summary = f"Collectors: {act} active / {unav} unavailable  |  Coverage: {pct}  |  Last scan: {last_scan_str}"
        else:
            pct, cov_color = "No data", "#94A3B8"
            tip = f"Endpoint: {self.cfg.endpoint_name}\nNo collector scan recorded yet."
            cov_summary = "Collectors: No scan data  |  Coverage: No data"

        if hasattr(self, "lbl_collector_coverage"):
            self.lbl_collector_coverage.setText(cov_summary)
            self.lbl_collector_coverage.setToolTip(tip)
            self.lbl_collector_coverage.setStyleSheet(f"font-size: 11px; color: {cov_color};")

        self.cards["total_hw"].set_value(
            phys_connected,
            f"{summ['total_rows']} PnP • {hidden_sub} sub",
        )
        self.cards["total_hw"].setToolTip(
            f"Physical connected hardware: {phys_connected}\n"
            f"Internal PC parts: {summ['internal_system_connected']}\n"
            f"Built-in USB (hubs/cam/BT): {summ['internal_usb_connected']}\n"
            f"External USB peripherals: {ext_usb}\n"
            f"Bluetooth profiles: {summ['bluetooth_profiles_connected']}\n"
            f"Network adapters: {summ['network_connected']}\n"
            f"Hidden child/HID interfaces: {summ['child_interfaces_connected']}\n"
            f"Hidden duplicate raw paths: {summ['duplicate_paths_connected']}\n"
            f"Total raw DB rows: {summ['total_rows']}\n\nClick to open Hardware Inventory."
        )
        self.cards["usb"].set_value(
            ext_usb,
            f"{summ['internal_usb_connected']} built-in • {hidden_sub} sub",
        )
        self.cards["usb"].setToolTip(
            f"Actual plugged-in external USB devices: {ext_usb}\n"
            f"Built-in laptop USB (root hubs, webcam, BT): {summ['internal_usb_connected']}\n"
            f"Hidden composite/HID sub-interfaces & duplicates: {hidden_sub}\n\nClick to open USB Security."
        )
        self.cards["network"].set_value(net)
        self.cards["routers"].set_value(routers)
        self.cards["switches"].set_value(switches)
        self.cards["approved"].set_value(approved)
        self.cards["unapproved"].set_value(unapproved, "Pending review")
        self.cards["open_alerts"].set_value(open_al)
        self.cards["cfg_changes"].set_value(cfg_ch)
        self.cards["fw_unverified"].set_value(fw_unv)
        self.cards["insp_pending"].set_value(insp_p)
        self.cards["coverage"].set_value(pct)
        self.cards["coverage"].setToolTip(tip)
        self.cards["coverage"].lbl_value.setStyleSheet(f"color: {cov_color}; font-size: 18px; font-weight: 700; border: none;")

        # Show concise friendly physical category distribution
        from collections import Counter
        _short_cat = {
            "Bluetooth Profile / Device": "Bluetooth",
            "Motherboard / PCIe Chipset": "PCIe / Chipset",
            "Network Adapter": "Network",
            "USB Composite Device": "USB Composite",
            "USB Hub": "USB Hub",
            "System Memory (RAM)": "RAM",
            "Graphics Adapter": "Graphics",
            "Audio Controller": "Audio",
            "USB Flash Drive / Storage": "USB Storage",
            "Built-in Keyboard": "Built-in KB",
            "Built-in Touchpad": "Touchpad",
            "USB Camera / Webcam": "USB Camera",
            "USB Bluetooth Adapter": "USB Bluetooth",
            "USB Interface / Unclassified": "USB Device",
        }
        cat_counts = Counter(
            _short_cat.get(d["_friendly_class"], d["_friendly_class"])
            for d in annotated
            if d.get("connected") and d["_role"] not in ("child_interface", "duplicate_path")
        )
        self.chart_categories.set_data([(lbl, cnt, "#38BDF8") for lbl, cnt in cat_counts.most_common(8)])

        al_sev = self.db.fetch_all("SELECT severity, COUNT(*) AS c FROM security_alerts WHERE status = 'open' GROUP BY severity ORDER BY c DESC")
        self.chart_alerts.set_data([(r["severity"], int(r["c"]), _sev_color(r["severity"])) for r in al_sev])

        hide_noise = hasattr(self, "chk_dash_hide_noise") and self.chk_dash_hide_noise.isChecked()
        sql_ev = (
            "SELECT event_uuid, timestamp, event_type, asset_name, severity, certainty, source, summary "
            "FROM security_events "
            + ("WHERE event_type != 'DEVICE_CHANGED' " if hide_noise else "")
            + "ORDER BY id DESC LIMIT 40"
        )
        evs = self.db.fetch_all(sql_ev)
        ev_map = {
            "DEVICE_CONNECTED": "Connected",
            "DEVICE_DISCONNECTED": "Disconnected",
            "DEVICE_CHANGED": "Bus Changed",
            "DEVICE_RECONNECTED": "Reconnected",
            "DEVICE_OBSERVED": "Observed",
            "HARDWARE_BASELINE_APPROVED": "Baseline OK",
            "BASELINE_APPROVED": "Baseline OK",
            "BASELINE_CREATED": "Baseline OK",
            "FIRMWARE_VERSION_CHANGED": "FW Changed",
            "MONITORING_GAP": "Gap / Warning",
        }
        rows, ids = [], []
        for r in evs:
            if not self._matches(r[1], r[2], r[3], r[4], r[7]):
                continue
            raw_ev = str(r[2] or "")
            raw_sum = str(r[7] or "")
            clean_sum = raw_sum
            if raw_sum.startswith("Stage A (arrival): "):
                clean_sum = "Connected: " + raw_sum[19:]
            elif raw_sum.startswith("Stage A (removal): "):
                clean_sum = "Removed: " + raw_sum[19:]
            elif raw_sum.startswith("Stage A (change): hardware-event"):
                clean_sum = "Windows bus refresh notification"
            elif raw_sum.startswith("Stage A (change): "):
                clean_sum = "Updated: " + raw_sum[18:]
            ids.append(str(r[0]))
            rows.append([
                format_local(r[1], self.cfg.timezone),
                ev_map.get(raw_ev, raw_ev.replace("_", " ").title()),
                r[3] or "-",
                r[4],
                r[5],
                clean_sum,
            ])
        _populate_table(self.tbl_dash_events, rows, color_col=3, row_ids=ids)
        self.tbl_dash_events.horizontalHeader().setStretchLastSection(True)

    def _show_event_detail_popup(self, tbl: QTableWidget) -> None:
        ev_uuid = self._selected_id(tbl)
        if not ev_uuid:
            return
        row = self.db.fetch_one("SELECT * FROM security_events WHERE event_uuid = ?", (ev_uuid,))
        if not row:
            return
        msg = (
            f"Event ID: {row['event_uuid']}\n"
            f"Time: {format_local(row['timestamp'], self.cfg.timezone)} ({row['timestamp']})\n"
            f"Type: {row['event_type']}  |  Severity: {row['severity']}  |  Certainty: {row['certainty']}\n"
            f"Endpoint: {row['endpoint_id']}  |  Source: {row['source']}\n"
            f"Asset: {row['asset_name']}\n"
            f"Summary: {row['summary']}"
        )
        QMessageBox.information(self, "Security Event Details", msg)

    def _refresh_events_into_live(self) -> None:
        self._update_live_mode_label()
        evs = self.db.fetch_all("SELECT timestamp, event_type, asset_name, severity, certainty, source, summary FROM security_events ORDER BY id DESC LIMIT 200")
        rows = [[format_local(r[0], self.cfg.timezone), r[1], r[2], r[3], r[4], r[5], r[6]] for r in evs if self._matches(*r)]
        _populate_table(self.tbl_live, rows, color_col=3)

    def _refresh_hardware(self) -> None:
        all_rows = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices ORDER BY hardware_class, name LIMIT 1000")]
        annotated = annotate_devices(all_rows)
        summ = compute_device_summary(all_rows)
        expert = hasattr(self, "cmb_hw_view") and self.cmb_hw_view.currentIndex() == 1
        rows, ids = [], []
        for d in annotated:
            if not expert and d["_role"] in ("child_interface", "duplicate_path"):
                continue
            if not self._matches(d["_friendly_name"], d["_role_label"], d["_friendly_class"], d.get("manufacturer"), d.get("serial_number"), d.get("mac_address")):
                continue
            ids.append(d["device_uuid"])
            rows.append([
                d["_friendly_name"],
                d["_role_label"],
                d["_friendly_class"],
                d.get("bus_type") or "-",
                d.get("manufacturer") or "Unavailable",
                d.get("serial_number") or d.get("instance_id") or "-",
                "Yes" if d.get("connected") else "No",
                d.get("approval_status"),
                d["_explanation"],
            ])
        _populate_table(self.tbl_hw, rows, row_ids=ids)
        if hasattr(self, "lbl_hw_summary"):
            self.lbl_hw_summary.setText(
                f"Showing {len(rows)} {'PnP entries' if expert else 'physical devices'}  "
                f"({summ['physical_connected']} connected physical • {summ['child_interfaces_connected'] + summ['duplicate_paths_connected']} hidden sub-interfaces/dups • {summ['disconnected_history']} disconnected)"
            )

    def _refresh_usb(self) -> None:
        all_rows = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices ORDER BY last_observed DESC LIMIT 1000")]
        annotated = annotate_devices(all_rows)
        summ = compute_device_summary(all_rows)
        mode = self.cmb_usb_view.currentIndex() if hasattr(self, "cmb_usb_view") else 0
        rows, ids = [], []
        for d in annotated:
            role = d["_role"]
            cls = str(d.get("hardware_class") or "").lower()
            bus = str(d.get("bus_type") or "").upper()
            if mode == 0:
                # RC15: Only currently connected physical external USB devices (hide disconnected ghost rows like 0000:0002)
                if role != "external_usb" or not d.get("connected"):
                    continue
            elif mode == 1:
                if role not in ("external_usb", "internal_usb"):
                    continue
            else:
                if not (bus in ("USB", "HID") or cls.startswith("usb_") or role in ("external_usb", "internal_usb", "child_interface", "duplicate_path")):
                    continue
            if not self._matches(d["_friendly_name"], d["_role_label"], d.get("vendor_id"), d.get("product_id"), d.get("serial_number")):
                continue
            vp = f"{d.get('vendor_id')}:{d.get('product_id')}" if d.get("vendor_id") and d.get("product_id") else "-"
            ids.append(d["device_uuid"])
            rows.append([
                d["_friendly_name"],
                d["_role_label"],
                d["_friendly_class"],
                vp,
                d.get("serial_number") or "-",
                "Yes" if d.get("connected") else "No",
                d.get("approval_status"),
                format_local(d.get("last_observed"), self.cfg.timezone),
                d["_explanation"],
            ])
        _populate_table(self.tbl_usb, rows, row_ids=ids)
        if hasattr(self, "lbl_usb_summary"):
            self.lbl_usb_summary.setText(
                f"External USB: {summ['external_usb_connected']}  •  Built-in USB: {summ['internal_usb_connected']}  •  "
                f"Sub-interfaces/Dups: {summ['child_interfaces_connected'] + summ['duplicate_paths_connected']}  (showing {len(rows)})"
            )

    def _refresh_network(self) -> None:
        items = self.db.fetch_all("SELECT * FROM network_assets ORDER BY last_observed DESC LIMIT 500")
        rows = [
            [r["ip_address"], r["mac_address"], r["manufacturer"], r["state"], "Yes" if r["is_randomized_mac"] else "No", "Yes" if r["is_virtual"] else "No", r["observation_source"], format_local(r["last_observed"], self.cfg.timezone)]
            for r in items if self._matches(r["ip_address"], r["mac_address"], r["manufacturer"])
        ]
        _populate_table(self.tbl_net, rows)
        devs = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices WHERE endpoint_id = ? LIMIT 200", (self.cfg.endpoint_name,))]
        inf = self.infra.list_assets()
        self.rel_map.populate(self.cfg.endpoint_name, devs, inf, network_assets=[dict(r) for r in items])

    def _refresh_routers(self) -> None:
        items = self.infra.list_assets("router")
        ids = [r["infra_uuid"] for r in items]
        rows = [[r["name"], r["manufacturer"], r["model"], r["management_ip"], r["firmware_version"], r["config_integrity_status"], r["firmware_evidence_status"], format_local(r["last_verified_at"], self.cfg.timezone)] for r in items]
        _populate_table(self.tbl_routers, rows, row_ids=ids)

        diffs = self.infra.list_diffs()
        d_rows = [[d["parameter"], d["approved_value"], d["current_value"], d["change_category"], d["severity"], d["config_scope"], format_local(d["observed_at"], self.cfg.timezone)] for d in diffs]
        _populate_table(self.tbl_router_diffs, d_rows, color_col=4)

    def _refresh_switches(self) -> None:
        items = self.db.fetch_all("SELECT * FROM managed_infrastructure WHERE asset_type IN ('switch','access_point','firewall','modem') ORDER BY asset_type, name")
        rows = [[r["name"], r["asset_type"], r["manufacturer"], r["model"], r["management_ip"], r["firmware_version"], r["config_integrity_status"], format_local(r["last_verified_at"], self.cfg.timezone)] for r in items]
        _populate_table(self.tbl_sw_ap, rows)

    def _refresh_firmware(self) -> None:
        fw = self.db.fetch_all("SELECT * FROM firmware_inventory ORDER BY device_name")
        _populate_table(self.tbl_fw, [[r["device_name"], r["device_class"], r["installed_version"], r["approved_version"], r["status"], r["evidence_source"], format_local(r["last_checked_at"], self.cfg.timezone)] for r in fw])
        refs = self.db.fetch_all("SELECT * FROM firmware_reference_files ORDER BY imported_at DESC")
        _populate_table(self.tbl_fw_refs, [[r["filename"], r["version"], r["sha256_digest"][:24] + "...", r["signature_status"], r["imported_by"], format_local(r["imported_at"], self.cfg.timezone)] for r in refs])

    def _refresh_baselines(self) -> None:
        items = self.baselines.list_baselines()
        ids = [b["baseline_uuid"] for b in items]
        rows = [[b["asset_uuid"], b["asset_type"], b["category"], f"v{b['version']}", "Yes" if b["is_active"] else "No", b["approved_by"], format_local(b["approval_timestamp"], self.cfg.timezone), b["integrity_digest"][:24] + "..."] for b in items]
        _populate_table(self.tbl_baselines, rows, row_ids=ids)

    def _refresh_bluetooth(self) -> None:
        devs = list_bluetooth_devices(self.db)
        _populate_table(self.tbl_bt, [[r["name"], r["hardware_class"], r["manufacturer"], r["instance_id"], "Yes" if r["connected"] else "No", r["approval_status"], format_local(r["last_observed"], self.cfg.timezone)] for r in devs])

    def _refresh_inspections(self) -> None:
        items = self.inspections.list_inspections()
        ids = [i["inspection_uuid"] for i in items]
        rows = [[i["asset_tag"], i["installation_location"], i["seal_number"], i["inspector_name"], i["status"], format_local(i["inspection_date"], self.cfg.timezone), i["notes"]] for i in items]
        _populate_table(self.tbl_insp, rows, row_ids=ids)

    def _refresh_alerts(self) -> None:
        items = self.db.fetch_all("SELECT * FROM security_alerts ORDER BY created_at DESC LIMIT 500")
        flt = self.cmb_alert_filter.currentIndex() if hasattr(self, "cmb_alert_filter") else 0
        rows, ids = [], []
        open_n = ack_n = res_n = 0
        for a in items:
            st = str(a["status"] or "")
            if st == "open":
                open_n += 1
            elif st == "acknowledged":
                ack_n += 1
            else:
                res_n += 1
            if flt == 0 and st != "open":
                continue
            if flt == 1 and st != "acknowledged":
                continue
            if flt == 2 and st != "resolved":
                continue
            if not self._matches(a["asset_name"], a["title"], a["rule_id"], a["severity"], a["status"]):
                continue
            ids.append(a["alert_uuid"])
            rows.append([
                format_local(a["created_at"], self.cfg.timezone),
                a["rule_id"],
                a["severity"],
                a["risk_score"],
                a["confidence"],
                a["asset_name"],
                a["title"],
                a["status"],
                a["evidence_source"],
            ])
        _populate_check_table(self.tbl_alerts, rows, color_col=3, row_ids=ids)
        if hasattr(self, "lbl_alerts_summary"):
            self.lbl_alerts_summary.setText(f"{open_n} open • {ack_n} ack • {res_n} resolved (showing {len(rows)})")

    def _refresh_cases(self) -> None:
        items = self.db.fetch_all("SELECT * FROM investigation_cases ORDER BY updated_at DESC")
        ids = [c["case_uuid"] for c in items]
        rows = [[c["title"], c["asset_name"], c["severity"], c["status"], c["assigned_to"], format_local(c["created_at"], self.cfg.timezone), c["summary"]] for c in items]
        _populate_table(self.tbl_cases, rows, color_col=2, row_ids=ids)

    def _refresh_approvals(self) -> None:
        all_rows = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices ORDER BY connected DESC, approval_status DESC, name LIMIT 1000")]
        annotated = annotate_devices(all_rows)
        expert = hasattr(self, "cmb_appr_view") and self.cmb_appr_view.currentIndex() == 1
        rows, ids = [], []
        for d in annotated:
            if not expert and d["_role"] in ("child_interface", "duplicate_path"):
                continue
            if not self._matches(d["_friendly_name"], d["_role_label"], d["_friendly_class"], d.get("serial_number"), d.get("instance_id")):
                continue
            ids.append(d["device_uuid"])
            rows.append([
                d["_friendly_name"],
                d["_role_label"],
                d["_friendly_class"],
                d.get("bus_type") or "-",
                "Yes" if d.get("connected") else "No",
                d.get("serial_number") or d.get("instance_id") or "-",
                d.get("approval_status"),
                format_local(d.get("last_observed"), self.cfg.timezone),
            ])
        _populate_check_table(self.tbl_approvals, rows, row_ids=ids)

    def _device_context_menu(self, tbl: QTableWidget, pos) -> None:
        d_uuid = self._selected_id(tbl)
        if not d_uuid:
            return
        menu = QMenu(self)
        a_open = menu.addAction("Open 12-Tab Passport")
        menu.addSeparator()
        a_app = menu.addAction("Approve Device")
        a_res = menu.addAction("Restrict Device")
        a_un = menu.addAction("Mark Unreviewed")
        chosen = menu.exec(tbl.viewport().mapToGlobal(pos))
        if chosen == a_open:
            self._open_selected_device(tbl)
        elif chosen == a_app:
            self._apply_device_approval_id(d_uuid, "approved")
        elif chosen == a_res:
            self._apply_device_approval_id(d_uuid, "restricted")
        elif chosen == a_un:
            self._apply_device_approval_id(d_uuid, "unreviewed")

    def _apply_device_approval_id(self, d_uuid: str, status: str) -> None:
        now = utc_now_iso()
        self.db.execute("UPDATE hardware_devices SET approval_status = ? WHERE device_uuid = ?", (status, d_uuid))
        self.db.execute(
            "INSERT INTO device_approvals (approval_uuid, device_uuid, approval_status, approved_by, updated_at) VALUES (?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), d_uuid, status, self.cfg.current_admin, now),
        )
        self.audit.record(self.cfg.current_admin, f"device_{status}", "hardware_device", d_uuid)
        self.refresh_all()

    def _refresh_policies(self) -> None:
        rules = self.rules.list_rules()
        ids = [r.rule_id for r in rules]
        rows = [[r.rule_id, r.display_name, r.severity, r.risk_weight, r.scope, "Yes" if r.enabled else "No", r.cooldown_sec, r.recommended_response] for r in rules if self._matches(r.rule_id, r.display_name, r.description)]
        _populate_table(self.tbl_rules, rows, color_col=2, row_ids=ids)

    def _refresh_events(self) -> None:
        evs = self.db.fetch_all("SELECT timestamp, event_type, severity, certainty, asset_name, endpoint_id, source, summary FROM security_events ORDER BY id DESC LIMIT 500")
        rows = [[format_local(r[0], self.cfg.timezone), r[1], r[2], r[3], r[4], r[5], r[6], r[7]] for r in evs if self._matches(*r)]
        _populate_table(self.tbl_events, rows, color_col=2)
        period = self.cmb_timeline_period.currentText() if hasattr(self, "cmb_timeline_period") else "all"
        sess = self.sessions.query_timeline(period=period, device_query=self._search_filter or None, limit=250)
        s_rows = [
            [
                s["device_name"], s["device_category"],
                format_local(s["connected_at"], self.cfg.timezone),
                format_local(s["disconnected_at"], self.cfg.timezone) if s["disconnected_at"] else "Active",
                round(s["duration_seconds"], 1) if s["duration_seconds"] is not None else "-",
                s["approval_status"], s["risk_score"], s["certainty"], s["source"],
            ]
            for s in sess
        ]
        _populate_table(self.tbl_sessions, s_rows)

    def _refresh_endpoints(self) -> None:
        eps = self.db.fetch_all("SELECT * FROM endpoints ORDER BY last_seen DESC")
        _populate_table(self.tbl_endpoints, [[r["endpoint_id"], r["hostname"], f"{r['os_name'] or ''} {r['os_version'] or ''}".strip(), r["deployment_mode"], r["health_status"], r["coverage_status"], format_local(r["last_seen"], self.cfg.timezone)] for r in eps])
        enr = self.enrollment.list_agents()
        ids = [e["endpoint_id"] for e in enr]
        _populate_table(self.tbl_enrolled, [[e["endpoint_id"], e["hostname"], e["cert_serial"], e["status"], format_local(e["enrolled_at"], self.cfg.timezone), format_local(e["last_heartbeat"], self.cfg.timezone)] for e in enr], row_ids=ids)
        if hasattr(self, "enterprise_panel"):
            self.enterprise_panel.refresh_all()

    def _refresh_reports(self) -> None:
        reps = self.db.fetch_all("SELECT * FROM report_history ORDER BY generated_at DESC LIMIT 100")
        _populate_table(self.tbl_reports, [[format_local(r["generated_at"], self.cfg.timezone), r["report_type"], r["format"], "Yes" if r["redacted"] else "No", (r["sha256_digest"] or "")[:20] + "...", r["file_path"]] for r in reps])

    def _refresh_health(self) -> None:
        hist = self.db.fetch_all("SELECT * FROM agent_health ORDER BY id DESC LIMIT 50")
        rows = []
        for r in hist:
            act = json.loads(r["active_collectors_json"] or "[]")
            unav = json.loads(r["unavailable_collectors_json"] or "[]")
            rows.append([format_local(r["reported_at"], self.cfg.timezone), r["endpoint_id"], r["status"], r["cpu_percent"], r["memory_mb"], r["queue_depth"], r["dropped_events"], ", ".join(act), ", ".join(unav) or "None"])
        _populate_table(self.tbl_health, rows)
        ev_count = self.db.fetch_scalar("SELECT COUNT(*) FROM security_events")
        db_size_mb = round(self.cfg.db_path.stat().st_size / (1024 * 1024), 2) if self.cfg.db_path.exists() else 0.0
        self.lbl_health_info.setText(
            f"Database: {self.cfg.db_path} ({db_size_mb} MB)  |  Events: {ev_count}  |  SQLite WAL\n"
            f"Mode: {self.agent.monitoring_status()['state']}  |  "
            f"Last native: {self.agent.last_native_event_at or 'None yet'}  |  "
            f"Last recon: {self.agent.last_scan_at or 'None'}  |  "
            f"Pending enrich: {self.agent.pipeline.metrics()['queue_depth']}  |  "
            f"Dropped: {self.agent.dispatcher.dropped_count}"
        )
        lbl, col = self._monitoring_mode_label()
        self.badge_status.set_badge(lbl, col)
        if hasattr(self, "lbl_live_mode"):
            st = self.agent.monitoring_status()
            self.lbl_live_mode.setText(
                f"Mode: {lbl}  |  Native events: {st['native_event_count']}  |  "
                f"Last native: {st['last_native_event_at'] or 'waiting'}  |  "
                f"Pending enrich: {st['pending_enrichments']}  |  Dropped: {st['dropped_notifications']}"
            )
        if hasattr(self, "security_center"):
            self.security_center.refresh_all()

    def _open_acceptance_wizard(self) -> None:
        from PySide6.QtWidgets import (
            QApplication, QComboBox, QDialog, QFormLayout, QGroupBox, QProgressBar, QSpinBox, QTextEdit,
        )

        dlg = QDialog(self)
        dlg.setWindowTitle("Hardware Acceptance Wizard")
        dlg.resize(780, 620)
        dlg.setMinimumSize(640, 500)
        layout = QVBoxLayout(dlg)

        # Prominent operator instruction banner
        lbl_instruction = QLabel("INSERT USB DEVICE")
        lbl_instruction.setAlignment(Qt.AlignCenter)
        lbl_instruction.setWordWrap(True)
        lbl_instruction.setStyleSheet(
            "font-size: 16px; font-weight: bold; padding: 10px 14px; border-radius: 6px; "
            "background-color: #1E293B; color: #38BDF8; border: 1px solid #334155;"
        )
        layout.addWidget(lbl_instruction)

        # Large progress indicator + separate Verified / Pending / Failed cycle counts
        prog_bar = QProgressBar(dlg)
        prog_bar.setMinimum(0)
        prog_bar.setMaximum(20)
        prog_bar.setValue(0)
        prog_bar.setMinimumHeight(24)
        prog_bar.setFormat("Verified: %v / %m (%p%)")
        layout.addWidget(prog_bar)

        lbl_counts = QLabel("Verified: 0 / 20   |   Pending: 20   |   Failed: 0")
        lbl_counts.setAlignment(Qt.AlignCenter)
        lbl_counts.setStyleSheet("font-size: 13px; font-weight: bold;")
        layout.addWidget(lbl_counts)

        form = QFormLayout()
        cmb_cat = QComboBox(dlg)
        cmb_cat.addItems(list(ACCEPTANCE_CATEGORIES))
        spn_cycles = QSpinBox(dlg)
        spn_cycles.setRange(1, 100)
        spn_cycles.setValue(20)
        cmb_mode = QComboBox(dlg)
        cmb_mode.addItems(["physical", "synthetic"])
        form.addRow("Category:", cmb_cat)
        form.addRow("Target Cycles:", spn_cycles)
        form.addRow("Mode:", cmb_mode)
        layout.addLayout(form)

        # Prominent friendly device summary (word-wrapped, selectable/copyable)
        lbl_device = QLabel("Detected Device: waiting for hardware...")
        lbl_device.setWordWrap(True)
        lbl_device.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lbl_device.setStyleSheet("font-size: 13px; font-weight: bold; padding: 4px 0;")
        layout.addWidget(lbl_device)

        lbl_info = QLabel("Idle — select a category and click Start.")
        lbl_info.setWordWrap(True)
        lbl_info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(lbl_info)

        # Expandable full device details with copy button
        grp_details = QGroupBox("Full Device Details (Expand / Copy)")
        grp_details.setCheckable(True)
        grp_details.setChecked(False)
        det_layout = QVBoxLayout(grp_details)
        txt_details = QTextEdit(grp_details)
        txt_details.setReadOnly(True)
        txt_details.setMinimumHeight(90)
        txt_details.setVisible(False)
        b_copy = QPushButton("Copy Details")
        b_copy.setVisible(False)
        det_layout.addWidget(txt_details)
        det_layout.addWidget(b_copy)
        grp_details.toggled.connect(lambda checked: (txt_details.setVisible(checked), b_copy.setVisible(checked)))
        b_copy.clicked.connect(lambda: QApplication.clipboard().setText(txt_details.toPlainText()))
        layout.addWidget(grp_details)

        btn_row = QHBoxLayout()
        b_start = QPushButton("Start")
        b_refresh = QPushButton("Status")
        b_retry = QPushButton("Retry Failed Cycle")
        b_pause = QPushButton("Pause")
        b_resume = QPushButton("Resume")
        b_stop = QPushButton("Stop & Save")
        b_close = QPushButton("Close")
        for b in (b_start, b_refresh, b_retry, b_pause, b_resume, b_stop, b_close):
            btn_row.addWidget(b)
        layout.addLayout(btn_row)

        managed = self.agent.deployment_role == "managed_gui"

        def _banner_color(instr: str) -> tuple[str, str]:
            up = instr.upper()
            if "ALL CYCLES VERIFIED" in up or "CYCLE VERIFIED" in up:
                return "#064E3B", "#6EE7B7"
            if "INCOMPLETE" in up or "RETRY" in up:
                return "#7F1D1D", "#FCA5A5"
            if "SAFELY REMOVE" in up:
                return "#78350F", "#FCD34D"
            if "VERIFYING" in up or "DETECTED" in up:
                return "#1E3A8A", "#93C5FD"
            if "PAUSED" in up:
                return "#334155", "#CBD5E1"
            return "#1E293B", "#38BDF8"

        def _render(acc: Optional[dict], mon: Optional[dict]) -> None:
            mon_d = mon or self.agent.monitoring_status()
            mon_state = mon_d.get("state", "unknown")
            pending_enr = mon_d.get("pending_enrichments", (acc or {}).get("pending_enrichment_count", 0))
            last_nat = mon_d.get("last_native_event_at") or (acc or {}).get("last_native_notification_at") or "waiting"
            mode_lbl = f"{'Managed Agent IPC' if managed else 'Local'} ({(acc or {}).get('mode', cmb_mode.currentText())})"

            if not acc or not acc.get("record"):
                target = spn_cycles.value()
                prog_bar.setMaximum(max(1, target))
                prog_bar.setValue(0)
                lbl_counts.setText(f"Verified: 0 / {target}   |   Pending: {target}   |   Failed: 0")
                instr = "INSERT USB DEVICE"
                bg, fg = _banner_color(instr)
                lbl_instruction.setText(instr)
                lbl_instruction.setStyleSheet(
                    f"font-size: 16px; font-weight: bold; padding: 10px 14px; border-radius: 6px; "
                    f"background-color: {bg}; color: {fg}; border: 1px solid #334155;"
                )
                lbl_device.setText("Detected Device: waiting for hardware...")
                last_rej = (acc or {}).get("last_rejection_reason") or "none"
                lbl_info.setText(
                    f"Monitoring Mode: {mode_lbl}  |  State: {mon_state}\n"
                    f"Expected Category: {cmb_cat.currentText()}  |  Observed Category: none\n"
                    f"Connection: disconnected  |  Classification Status: {(acc or {}).get('classification_status', 'idle')}\n"
                    f"Source: {(acc or {}).get('last_classification_source') or 'none'}  |  Pending Enrichments: {pending_enr}\n"
                    f"Last Accepted Event: none\n"
                    f"Last Rejected Event: {last_rej}\n"
                    f"Last Notification: {last_nat}\n"
                    f"Automatic Receipt: Not verified  |  Operator Confirmed (G2): Pending"
                )
                txt_details.setPlainText(f"Mode: {mode_lbl}\nState: {mon_state}\nNo active run yet.")
                b_retry.setEnabled(False)
                return

            rec = acc["record"]
            completed = int(rec.get("cycles_completed", 0))
            target = max(1, int(rec.get("target_cycles", 20)))
            failed = int(acc.get("failed_cycles", 0))
            remaining = max(0, target - completed)
            prog_bar.setMaximum(target)
            prog_bar.setValue(completed)
            lbl_counts.setText(f"Verified: {completed} / {target}   |   Pending: {remaining}   |   Failed: {failed}")

            instr = str(acc.get("operator_instruction") or "INSERT USB DEVICE")
            bg, fg = _banner_color(instr)
            lbl_instruction.setText(instr)
            lbl_instruction.setStyleSheet(
                f"font-size: 16px; font-weight: bold; padding: 10px 14px; border-radius: 6px; "
                f"background-color: {bg}; color: {fg}; border: 1px solid #334155;"
            )

            det_name = acc.get("last_detected_device_name") or "waiting for device..."
            conn_st = acc.get("last_connection_status", "disconnected")
            lbl_device.setText(f"Detected Device: {det_name}   [{conn_st.upper()}]")

            conf = acc.get("last_classification_confidence")
            conf_txt = f"{conf:.2f}" if isinstance(conf, (int, float)) else "-"
            lbl_info.setText(
                f"Monitoring Mode: {mode_lbl}  |  State: {mon_state}\n"
                f"Expected Category: {rec.get('category', '-')}  |  Observed Category: {acc.get('last_observed_category') or 'unresolved'}\n"
                f"Status: {rec.get('status', '-')}  |  Awaiting: {acc.get('awaiting_action', 'idle')}  |  Pending Enrichments: {pending_enr}\n"
                f"Classification Status: {acc.get('classification_status', 'idle')}  |  Source: {acc.get('last_classification_source') or 'none'}  |  Confidence: {conf_txt}\n"
                f"Last Accepted Event: {acc.get('last_accepted_event') or 'none'}\n"
                f"Last Rejected Event: {acc.get('last_rejected_event') or acc.get('last_rejection_reason') or 'none'}\n"
                f"Last Notification: {last_nat}\n"
                f"Automatic Receipt: {'Verified' if acc.get('automatic_receipt_verified') else 'Not verified'}  |  Operator Confirmed (G2): {'Yes' if acc.get('operator_confirmed') else 'Pending'}"
            )
            txt_details.setPlainText(
                f"Run ID: {rec.get('test_run_uuid', '-')}\n"
                f"Cycle UUID: {acc.get('current_cycle_uuid') or '-'}\n"
                f"Device Name: {det_name}\n"
                f"Full Device Path: {acc.get('last_detected_device_path') or '-'}\n"
                f"Observed Category: {acc.get('last_observed_category') or '-'}\n"
                f"Classification Source: {acc.get('last_classification_source') or '-'}\n"
                f"Classification Confidence: {conf_txt}\n"
                f"Last Accepted Event: {acc.get('last_accepted_event') or '-'}\n"
                f"Last Rejected Event: {acc.get('last_rejected_event') or '-'}\n"
                f"Notes: {rec.get('notes') or '-'}"
            )
            b_retry.setEnabled(rec.get("status") not in ("PHYSICAL_PASS", "SYNTHETIC_PASS"))

        def _ipc_call(command: str, payload: Optional[dict] = None) -> Optional[dict]:
            from cybershield.services.local_ipc import send_ipc_command
            tok_path = self.cfg.keys_path / "ipc.token"
            if not tok_path.exists():
                QMessageBox.warning(dlg, "Agent Unavailable", "External monitoring agent token not found.")
                return None
            try:
                tok = tok_path.read_text(encoding="utf-8").strip()
                body = dict(payload or {})
                body["session_token"] = self.sec.session_token
                resp = send_ipc_command(self.cfg.ipc_host, self.cfg.ipc_port, tok, command, body, timeout=5.0)
                if not resp.get("ok"):
                    QMessageBox.warning(dlg, "Acceptance Rejected", str(resp.get("error", "Unknown error")))
                    return None
                return resp
            except Exception as exc:
                QMessageBox.warning(dlg, "IPC Error", str(exc))
                return None

        def _do_start() -> None:
            cat = cmb_cat.currentText()
            cycles = int(spn_cycles.value())
            mode = cmb_mode.currentText()
            if managed:
                resp = _ipc_call("acceptance_start", {"category": cat, "cycles": cycles, "mode": mode})
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = AcceptanceWizardController(self.cfg.data_path / "acceptance_progress.json", target_cycles=cycles)
            inv_n = int(self.db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"))
            ctrl.start_session(cat, initial_inventory_count=inv_n, target_cycles=cycles, mode=mode)
            self.agent.attach_acceptance_controller(ctrl)
            _render(ctrl.status_snapshot(), self.agent.monitoring_status())

        def _do_status() -> None:
            if managed:
                resp = _ipc_call("acceptance_status")
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = getattr(self.agent, "_acceptance_controller", None)
            _render(ctrl.status_snapshot() if ctrl else None, self.agent.monitoring_status())

        def _do_retry() -> None:
            if managed:
                resp = _ipc_call("acceptance_retry")
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = getattr(self.agent, "_acceptance_controller", None)
            if ctrl:
                ctrl.restart_failed_cycle()
            _render(ctrl.status_snapshot() if ctrl else None, self.agent.monitoring_status())

        def _do_pause() -> None:
            if managed:
                resp = _ipc_call("acceptance_pause")
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = getattr(self.agent, "_acceptance_controller", None)
            if ctrl:
                ctrl.pause()
            _render(ctrl.status_snapshot() if ctrl else None, self.agent.monitoring_status())

        def _do_resume() -> None:
            if managed:
                resp = _ipc_call("acceptance_resume")
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = getattr(self.agent, "_acceptance_controller", None)
            if ctrl:
                ctrl.resume()
            _render(ctrl.status_snapshot() if ctrl else None, self.agent.monitoring_status())

        def _do_stop() -> None:
            if managed:
                resp = _ipc_call("acceptance_stop")
                if resp:
                    _render(resp.get("acceptance"), resp.get("monitoring_status"))
                return
            ctrl = getattr(self.agent, "_acceptance_controller", None)
            snap = None
            if ctrl:
                ctrl.cancel_active_session()
                snap = ctrl.status_snapshot()
            self.agent.attach_acceptance_controller(None)
            _render(snap, self.agent.monitoring_status())

        b_start.clicked.connect(_do_start)
        b_refresh.clicked.connect(_do_status)
        b_retry.clicked.connect(_do_retry)
        b_pause.clicked.connect(_do_pause)
        b_resume.clicked.connect(_do_resume)
        b_stop.clicked.connect(_do_stop)
        b_close.clicked.connect(dlg.accept)

        # RC11: Non-blocking 750 ms auto-refresh so the operator never has to spam Status
        poll_timer = QTimer(dlg)
        poll_timer.setInterval(750)
        def _auto_tick() -> None:
            if not managed:
                _do_status()
            else:
                from cybershield.services.local_ipc import send_ipc_command
                tok_path = self.cfg.keys_path / "ipc.token"
                if tok_path.exists():
                    try:
                        tok = tok_path.read_text(encoding="utf-8").strip()
                        resp = send_ipc_command(self.cfg.ipc_host, self.cfg.ipc_port, tok, "acceptance_status", {"session_token": self.sec.session_token}, timeout=0.6)
                        if resp.get("ok"):
                            _render(resp.get("acceptance"), resp.get("monitoring_status"))
                    except Exception:
                        pass
        poll_timer.timeout.connect(_auto_tick)
        dlg.finished.connect(lambda _r: poll_timer.stop())
        _do_status() if not managed else _render(None, None)
        poll_timer.start()
        dlg.exec()

    def _update_live_mode_label(self) -> None:
        lbl, col = self._monitoring_mode_label()
        self.badge_status.set_badge(lbl, col)
        if hasattr(self, "lbl_live_mode"):
            st = self.agent.monitoring_status()
            self.lbl_live_mode.setText(
                f"Mode: {lbl}  |  Native events: {st['native_event_count']}  |  "
                f"Last native: {st['last_native_event_at'] or 'waiting'}  |  "
                f"Pending enrich: {st['pending_enrichments']}  |  Dropped: {st['dropped_notifications']}"
            )

    def _monitoring_mode_label(self) -> tuple[str, str]:
        st = self.agent.monitoring_status()
        s = st["state"]
        mapping = {
            "native_monitoring_active": ("NATIVE ACTIVE", "#22C55E"),
            "native_monitoring_registered_waiting_first_event": ("NATIVE REGISTERED (WAIT)", "#38BDF8"),
            "running_reconciliation_only": ("RECONCILIATION ONLY", "#F59E0B"),
            "native_monitoring_disabled_by_admin": ("NATIVE DISABLED", "#94A3B8"),
            "monitoring_degraded": ("DEGRADED", "#EF4444"),
            "monitoring_stopped": ("MANUAL / STOPPED", "#94A3B8"),
        }
        return mapping.get(s, (s.upper(), "#94A3B8"))

    def _update_auth_badge(self) -> None:
        self.badge_admin.set_badge(self.sec.current_actor(), "#22C55E" if self.sec.session_token else "#94A3B8")

    def _open_login_or_lock(self) -> None:
        if self.sec.session_token:
            self.sec.auth.logout(self.sec.session_token)
            self.sec.session_token = None
            self._update_auth_badge()
            QMessageBox.information(self, "Session Locked", "Desktop session locked. Background monitoring agent remains active.")
            return
        if not self.sec.auth.has_any_account():
            self._open_setup_wizard()
            return
        dlg = AdminLoginDialog(self.sec, parent=self)
        if dlg.exec():
            self._update_auth_badge()
            if hasattr(self, "security_center"):
                self.security_center.refresh_all()

    def _open_setup_wizard(self) -> None:
        wiz = FirstRunSecurityWizard(self.sec, parent=self)
        if wiz.exec():
            self._update_auth_badge()
            if wiz.created_account_info:
                info = wiz.created_account_info
                msg = f"Administrator '{info['username']}' ({info['role']}) created.\nOne-time recovery codes (store offline):\n" + "\n".join(info["recovery_codes"])
                if info.get("totp_secret"):
                    msg += f"\n\nTOTP Seed (shown once):\n{info['totp_secret']}"
                QMessageBox.information(self, "Security Setup Complete", msg)
            if hasattr(self, "security_center"):
                self.security_center.refresh_all()

    # ---------- ACTIONS ----------
    def _selected_id(self, tbl: QTableWidget) -> Optional[str]:
        row = tbl.currentRow()
        if row < 0:
            return None
        item = tbl.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _open_selected_device(self, tbl: QTableWidget) -> None:
        dev_uuid = self._selected_id(tbl)
        if not dev_uuid:
            return
        dlg = HardwareDetailsDialog(self.db, dev_uuid, tz_name=self.cfg.timezone, parent=self)
        dlg.exec()

    def _register_infra(self, asset_type: str) -> None:
        name, ok = QInputDialog.getText(self, f"Register {asset_type.title()}", "Asset name (e.g. Office Router 01):")
        if not ok or not name.strip():
            return
        ip, _ = QInputDialog.getText(self, "Management IP", "Management IP (optional, read-only metadata):")
        self.infra.register_asset(name.strip(), asset_type=asset_type, management_ip=ip.strip() or None)
        self.refresh_current_page()

    def _import_infra_config(self, set_as_baseline: bool) -> None:
        infra_uuid = self._selected_id(self.tbl_routers)
        if not infra_uuid:
            QMessageBox.information(self, "Select Router", "Please select a router in the table first (or register one).")
            return
        fpath, _ = QFileDialog.getOpenFileName(self, "Select Exported Configuration", "", "Configs (*.json *.xml *.txt *.cfg *.conf *.csv);;All Files (*)")
        if not fpath:
            return
        try:
            res = self.infra.import_config(
                infra_uuid,
                file_path=Path(fpath),
                set_as_baseline=set_as_baseline,
                approved_by=self.cfg.current_admin if set_as_baseline else None,
            )
            msg = (
                f"Golden baseline v{res['version']} approved (SHA-256: {res['digest'][:16]}...)."
                if set_as_baseline
                else f"Snapshot v{res['version']} compared. Detected {res['diff_count']} difference(s). Secrets redacted."
            )
            QMessageBox.information(self, "Configuration Import Complete", msg)
            self.refresh_all()
        except Exception as exc:
            QMessageBox.warning(self, "Import Rejected", str(exc))

    def _import_firmware_ref(self) -> None:
        fpath, _ = QFileDialog.getOpenFileName(self, "Select Official Firmware Reference File", "", "All Files (*)")
        if not fpath:
            return
        ver, _ = QInputDialog.getText(self, "Reference Version", "Firmware version label (optional):")
        exp, _ = QInputDialog.getText(self, "Expected SHA-256", "Published vendor SHA-256 checksum (optional):")
        res = self.firmware.register_reference_file(
            Path(fpath), version=ver.strip() or None, expected_sha256=exp.strip() or None, imported_by=self.cfg.current_admin
        )
        QMessageBox.information(
            self, "Reference Package Imported",
            f"SHA-256: {res['sha256_digest']}\nStatus: {res['signature_status']}\n\n{res['note']}",
        )
        self._refresh_firmware()

    def _sec_authorize(self, permission: str) -> Optional[str]:
        try:
            return self.sec.authorize(permission)
        except PermissionError as exc:
            QMessageBox.warning(self, "Authorization Required", str(exc))
            return None

    def _approve_endpoint_baseline(self) -> None:
        actor = self._sec_authorize("approve_baselines")
        if not actor:
            return
        ans = QMessageBox.question(
            self, "Approve Trusted Baseline",
            f"Approve the currently connected hardware of '{self.cfg.endpoint_name}' as the new trusted baseline?\n\nApproving administrator: {actor}",
        )
        if ans != QMessageBox.Yes:
            return
        rec = self.baselines.create_and_approve_baseline(
            asset_uuid=self.cfg.endpoint_name,
            approved_by=actor,
            asset_type="endpoint",
            notes="Approved from CyberShield Sentinel Pro Desktop Console",
        )
        QMessageBox.information(
            self, "Baseline Approved",
            f"Baseline v{rec.version} created and signed.\nDigest: {rec.integrity_digest[:28]}...",
        )
        self.refresh_all()

    def _verify_selected_baseline(self) -> None:
        b_uuid = self._selected_id(self.tbl_baselines)
        if not b_uuid:
            return
        ok, msg = self.baselines.verify_baseline_integrity(b_uuid)
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Baseline Verification", msg)

    def _restore_selected_baseline(self) -> None:
        b_uuid = self._selected_id(self.tbl_baselines)
        if not b_uuid:
            return
        if self.baselines.restore_baseline(b_uuid, actor=self.cfg.current_admin):
            QMessageBox.information(self, "Restored", "Selected baseline version is now active.")
            self._refresh_baselines()

    def _run_baseline_comparison(self) -> None:
        active = self.baselines.get_active_baseline(self.cfg.endpoint_name)
        current = [dict(r) for r in self.db.fetch_all("SELECT * FROM hardware_devices WHERE endpoint_id = ? AND connected = 1", (self.cfg.endpoint_name,))]
        approved_items = active["hardware_inventory"] if active else []
        matrix = build_hardware_integrity_matrix(approved_items, current)
        _populate_table(
            self.tbl_matrix,
            [[m["component"], m["approved_reference"], m["current_observation"], m["difference_type"], m["evidence_confidence"], m["verification_status"], m["recommended_response"]] for m in matrix],
        )
        # 3-axis trust assessment (Risk, Confidence, Coverage)
        trust = compute_asset_trust_assessment(
            self.cfg.endpoint_name,
            parameters=[{"parameter": m["component"], "status": "Modified" if m["difference_type"] in ("ADDED", "REMOVED", "MODIFIED", "REPLACED") else ("Unavailable" if m["difference_type"] == "UNAVAILABLE" else ("Unverified" if m["difference_type"] == "UNVERIFIED" else "Matched")), "confidence": m["evidence_confidence"]} for m in matrix],
            risk_score=sum(15 for m in matrix if m["difference_type"] in ("ADDED", "REMOVED", "MODIFIED", "REPLACED")),
        )
        if not active:
            self.lbl_drift_summary.setText(
                f"No active trusted baseline yet | Risk: {trust['risk_score']} ({trust['risk_severity']}) | "
                f"Confidence: {trust['evidence_confidence']} | Verification Coverage: {trust['coverage_percent']}%"
            )
            _populate_table(self.tbl_drift, [])
            return
        res = compare_hardware_to_baseline(approved_items, current)
        counts = res["counts"]
        self.lbl_drift_summary.setText(
            f"Baseline v{active['version']} | Risk: {trust['risk_score']} ({trust['risk_severity']}) | "
            f"Confidence: {trust['evidence_confidence']} | Coverage: {trust['coverage_percent']}% | "
            f"Added: {counts['added']} Removed: {counts['removed']} Modified: {counts['modified']}"
        )
        rows = [[d["name"], d["hardware_class"], d["category"], d["field"], d["baseline_value"], d["current_value"], d["severity"]] for d in res["differences"]]
        _populate_table(self.tbl_drift, rows, color_col=6)

    def _create_inspection(self) -> None:
        tag, ok = QInputDialog.getText(self, "Physical Inspection", "Asset Tag / Number:")
        if not ok or not tag.strip():
            return
        seal, _ = QInputDialog.getText(self, "Tamper-Evident Seal", "Seal number (optional):")
        loc, _ = QInputDialog.getText(self, "Location", "Installation location:")
        self.inspections.create_inspection(
            asset_tag=tag.strip(), seal_number=seal.strip(),
            installation_location=loc.strip(), inspector_name=self.cfg.current_admin,
        )
        self._refresh_inspections()

    def _attach_inspection_evidence(self) -> None:
        i_uuid = self._selected_id(self.tbl_insp)
        if not i_uuid:
            QMessageBox.information(self, "Select Inspection", "Select an inspection record first.")
            return
        fpath, _ = QFileDialog.getOpenFileName(
            self, "Select Inspection Photo / Evidence", "",
            "Images & Docs (*.png *.jpg *.jpeg *.webp *.bmp *.pdf *.txt *.json)",
        )
        if not fpath:
            return
        desc, _ = QInputDialog.getText(self, "Evidence Description", "Description (e.g. Tamper seal close-up):")
        try:
            self.inspections.attach_evidence(
                i_uuid, Path(fpath), desc.strip() or "Inspection photo",
                actor=self.cfg.current_admin,
                storage_dir=self.cfg.data_path / "inspection_evidence",
            )
            QMessageBox.information(self, "Evidence Attached", "Validated, copied to protected storage, and SHA-256 recorded.")
        except Exception as exc:
            QMessageBox.warning(self, "Attachment Rejected", str(exc))

    def _update_inspection_status(self) -> None:
        i_uuid = self._selected_id(self.tbl_insp)
        if not i_uuid:
            return
        items = [s.value for s in InspectionStatus]
        st, ok = QInputDialog.getItem(self, "Update Inspection Status", "Status:", items, 0, False)
        if not ok:
            return
        notes, _ = QInputDialog.getText(self, "Notes", "Follow-up investigation notes:")
        self.inspections.update_status(i_uuid, st, notes, actor=self.cfg.current_admin)
        self._refresh_inspections()

    def _update_alert_status(self, new_status: str) -> None:
        ids = _checked_or_selected_ids(self.tbl_alerts)
        if not ids:
            return
        now = utc_now_iso()
        with self.db.transaction() as tx:
            for a_uuid in ids:
                tx.execute("UPDATE security_alerts SET status = ?, updated_at = ? WHERE alert_uuid = ?", (new_status, now, a_uuid))
        for a_uuid in ids:
            self.audit.record(self.cfg.current_admin, f"alert_{new_status}", "alert", a_uuid)
        self.status_bar.showMessage(f"Updated {len(ids)} alert(s) to {new_status}.")
        self.refresh_all()

    def _resolve_low_info_alerts(self) -> None:
        rows = self.db.fetch_all("SELECT alert_uuid FROM security_alerts WHERE status = 'open' AND severity IN ('Low', 'Informational')")
        if not rows:
            self.status_bar.showMessage("No open Low or Informational alerts to resolve.")
            return
        now = utc_now_iso()
        ids = [str(r["alert_uuid"]) for r in rows]
        with self.db.transaction() as tx:
            for a_uuid in ids:
                tx.execute("UPDATE security_alerts SET status = 'resolved', updated_at = ? WHERE alert_uuid = ?", (now, a_uuid))
        self.audit.record(self.cfg.current_admin, "alerts_bulk_resolved_low_info", "alert", f"count={len(ids)}")
        self.status_bar.showMessage(f"Resolved {len(ids)} Low/Informational alert(s).")
        self.refresh_all()

    def _alert_to_case(self) -> None:
        ids = _checked_or_selected_ids(self.tbl_alerts)
        a_uuid = ids[0] if ids else None
        if not a_uuid:
            return
        row = self.db.fetch_one("SELECT * FROM security_alerts WHERE alert_uuid = ?", (a_uuid,))
        if not row:
            return
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO investigation_cases
                (case_uuid, title, asset_id, asset_name, alert_uuid, status, severity, assigned_to, summary, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), f"Investigate: {row['title']}", row["asset_id"], row["asset_name"], a_uuid, row["severity"], self.cfg.current_admin, row["description"], now, now),
        )
        QMessageBox.information(self, "Case Created", "Investigation case opened in Investigation Center.")
        self.nav_list.setCurrentRow(13)

    def _create_case(self) -> None:
        title, ok = QInputDialog.getText(self, "New Investigation Case", "Case Title:")
        if not ok or not title.strip():
            return
        summary, _ = QInputDialog.getText(self, "Summary", "Initial observation summary:")
        now = utc_now_iso()
        self.db.execute(
            "INSERT INTO investigation_cases (case_uuid, title, status, severity, assigned_to, summary, created_at, updated_at) VALUES (?, ?, 'Open', 'Medium', ?, ?, ?, ?)",
            (str(uuid.uuid4()), title.strip(), self.cfg.current_admin, summary.strip(), now, now),
        )
        self._refresh_cases()

    def _update_case_status(self) -> None:
        c_uuid = self._selected_id(self.tbl_cases)
        if not c_uuid:
            return
        st, ok = QInputDialog.getItem(self, "Case Status", "Select new status:", [s.value for s in InvestigationStatus], 0, False)
        if not ok:
            return
        self.db.execute("UPDATE investigation_cases SET status = ?, updated_at = ? WHERE case_uuid = ?", (st, utc_now_iso(), c_uuid))
        self._refresh_cases()

    def _set_device_approval(self, status: str) -> None:
        ids = _checked_or_selected_ids(self.tbl_approvals)
        if not ids:
            return
        now = utc_now_iso()
        with self.db.transaction() as tx:
            for d_uuid in ids:
                tx.execute("UPDATE hardware_devices SET approval_status = ? WHERE device_uuid = ?", (status, d_uuid))
                tx.execute(
                    "INSERT INTO device_approvals (approval_uuid, device_uuid, approval_status, approved_by, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (str(uuid.uuid4()), d_uuid, status, self.cfg.current_admin, now),
                )
        for d_uuid in ids:
            self.audit.record(self.cfg.current_admin, f"device_{status}", "hardware_device", d_uuid)
        self.status_bar.showMessage(f"Marked {len(ids)} device(s) as {status}.")
        self.refresh_all()

    def _toggle_rule(self) -> None:
        actor = self._sec_authorize("edit_policies")
        if not actor:
            return
        rid = self._selected_id(self.tbl_rules)
        if not rid:
            return
        row = self.db.fetch_one("SELECT enabled FROM security_rules WHERE rule_id = ?", (rid,))
        if row:
            new_state = not bool(row["enabled"])
            self.rules.set_rule_enabled(rid, new_state)
            self.audit.record(actor, "rule_toggled", "security_rule", rid, {"enabled": new_state})
            self._refresh_policies()

    def _verify_event_chain(self) -> None:
        ok, count, err = self.db.verify_event_chain()
        msg = f"HMAC-SHA256 chain verified across {count} event(s)." if ok else f"Verification failed: {err}"
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Event Chain Integrity", msg)

    def _run_anomaly_summary(self) -> None:
        res = self.anomalies.analyze(window_days=self.cfg.anomaly_window_days)
        lines = [
            f"Window: {res['window_days']} days | Sample size: {res['sample_size']} | Confidence: {res['confidence']}",
            f"Sufficient evidence: {res['sufficient_evidence']}",
            "",
            res["note"],
        ]
        for f in res["findings"]:
            lines.append(f"- {f['summary']} (conf={f['confidence']})")
        QMessageBox.information(self, "Offline Statistical Analysis", "\n".join(lines))

    def _enroll_endpoint(self) -> None:
        if not self._sec_authorize("manage_endpoints"):
            return
        ep, ok = QInputDialog.getText(self, "Enroll Endpoint Agent", "Endpoint ID (e.g. ACCOUNTS-PC):")
        if not ok or not ep.strip():
            return
        res = self.enrollment.enroll_agent(ep.strip(), ep.strip())
        QMessageBox.information(self, "Certificate Issued", f"Endpoint '{ep.strip()}' enrolled.\nCert: {res['cert_path']}\nSerial: {res['cert_serial']}")
        self._refresh_endpoints()

    def _revoke_endpoint(self) -> None:
        if not self._sec_authorize("manage_endpoints"):
            return
        ep = self._selected_id(self.tbl_enrolled)
        if not ep:
            return
        self.enrollment.revoke_agent(ep)
        self._refresh_endpoints()

    def _generate_report(self) -> None:
        try:
            path = self.reports.generate(
                report_type=self.cmb_report_type.currentText(),
                fmt=self.cmb_report_fmt.currentText(),
                redact_ids=self.chk_redact.isChecked(),
                generated_by=self.cfg.current_admin,
            )
            QMessageBox.information(self, "Report Exported", f"Report saved locally:\n{path}")
            self._refresh_reports()
        except Exception as exc:
            QMessageBox.warning(self, "Report Failed", str(exc))

    def _run_full_integrity_check(self) -> None:
        db_ok, db_msg = self.db.integrity_check()
        ev_ok, ev_n, ev_err = self.db.verify_event_chain()
        au_ok, au_n, au_err = self.audit.verify_chain()
        summary = (
            f"SQLite PRAGMA integrity_check: {'OK' if db_ok else 'FAILED'} ({db_msg})\n"
            f"Security Events HMAC Chain: {'OK' if ev_ok else 'FAILED'} ({ev_n} rows{', ' + ev_err if ev_err else ''})\n"
            f"Admin Audit HMAC Chain: {'OK' if au_ok else 'FAILED'} ({au_n} rows{', ' + au_err if au_err else ''})"
        )
        (QMessageBox.information if (db_ok and ev_ok and au_ok) else QMessageBox.warning)(self, "Integrity Check", summary)

    def _create_backup(self) -> None:
        actor = self._sec_authorize("manage_backups")
        if not actor:
            return
        path, digest = backup_database(self.cfg.db_path, self.cfg.backups_path)
        self.audit.record(actor, "backup_created", "database", str(path), {"sha256": digest})
        QMessageBox.information(self, "Backup Created", f"Backup saved:\n{path}\nSHA-256: {digest[:32]}...")

    def _save_settings(self) -> None:
        self.cfg.organization = self.ed_org.text().strip() or __organization__
        self.cfg.current_admin = self.ed_admin.text().strip() or "local-admin"
        self.cfg.theme = self.cmb_theme.currentText()
        self.cfg.inventory_poll_interval_sec = self.spn_poll.value()
        self.cfg.retention_days = self.spn_ret.value()
        self.cfg.low_resource_mode = self.chk_lowres.isChecked()
        path = save_config(self.cfg)
        self.apply_theme(self.cfg.theme)
        self.badge_admin.set_badge(self.cfg.current_admin, "#94A3B8")
        self.audit.record(self.cfg.current_admin, "settings_updated", "config", str(path))
        QMessageBox.information(self, "Settings Saved", f"Configuration saved to:\n{path}")
