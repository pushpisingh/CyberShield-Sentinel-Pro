"""Interactive 3D-style native Qt Device Relationship Map (Tree View + Orbital 3D Graph View)."""

from __future__ import annotations

import math
from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QLinearGradient,
    QPainter,
    QPen,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from cybershield.hardware.classification import annotate_devices

STATUS_COLORS: dict[str, str] = {
    "approved": "#22C55E",
    "known": "#38BDF8",
    "pending": "#F59E0B",
    "alert": "#EF4444",
    "offline": "#64748B",
    "unavailable": "#A855F7",
    "hub": "#06B6D4",
    "endpoint": "#38BDF8",
    "network": "#818CF8",
}


class _GraphCanvas(QFrame):
    """Lightweight pseudo-3D interactive orbital graph (pure QPainter — zero WebEngine/GPU needed).

    Supports:
    - Left-drag: 3D orbit (yaw & pitch)
    - Right-drag / Shift+Left-drag: pan
    - Mouse wheel: smooth zoom
    - Hover: glowing highlight + info tooltip card
    - Click: select node & emit summary text
    - Auto-orbit toggle + Top-Down 2D + Reset View
    """

    def __init__(self, on_select=None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.setMinimumHeight(340)
        self.setMouseTracking(True)
        self.setCursor(Qt.OpenHandCursor)

        self._on_select = on_select
        self._zoom = 1.0
        self._yaw = 0.52       # radians
        self._pitch = 0.42     # radians (positive = tilted forward looking slightly down)
        self._pan = QPointF(0.0, 0.0)
        self._drag_mode: str | None = None  # 'orbit' | 'pan'
        self._last_pos = QPointF(0.0, 0.0)

        self._root_label = "Local Endpoint"
        self._nodes: list[dict[str, Any]] = []
        self._edges: list[tuple[int, int]] = []
        self._projected: list[tuple[int, float, float, float, float]] = []  # (idx, sx, sy, depth, r)
        self._hover_idx: int | None = None
        self._selected_idx: int | None = None

        self._orbit_timer = QTimer(self)
        self._orbit_timer.setInterval(45)
        self._orbit_timer.timeout.connect(self._tick_orbit)

    def set_auto_orbit(self, enabled: bool) -> None:
        if enabled:
            self._orbit_timer.start()
        else:
            self._orbit_timer.stop()

    def _tick_orbit(self) -> None:
        self._yaw = (self._yaw + 0.012) % (2.0 * math.pi)
        self.update()

    def set_graph(self, root_label: str, nodes: list[dict[str, Any]], edges: list[tuple[int, int]]) -> None:
        self._root_label = root_label
        self._nodes = nodes
        self._edges = edges
        self._hover_idx = None
        if self._selected_idx is not None and self._selected_idx >= len(nodes):
            self._selected_idx = None
        self.update()

    def zoom_by(self, factor: float) -> None:
        self._zoom = max(0.35, min(3.2, self._zoom * factor))
        self.update()

    def reset_view(self) -> None:
        self._zoom = 1.0
        self._yaw = 0.52
        self._pitch = 0.42
        self._pan = QPointF(0.0, 0.0)
        self.update()

    def top_down_view(self) -> None:
        self._yaw = 0.0
        self._pitch = 1.48
        self._zoom = 1.05
        self._pan = QPointF(0.0, 0.0)
        self.update()

    def _project(self, x: float, y: float, z: float, cx: float, cy: float, fov: float) -> tuple[float, float, float, float]:
        # Rotate around Y axis (yaw)
        cyaw, syaw = math.cos(self._yaw), math.sin(self._yaw)
        rx = x * cyaw - z * syaw
        rz = x * syaw + z * cyaw
        # Rotate around X axis (pitch)
        cp, sp = math.cos(self._pitch), math.sin(self._pitch)
        ry = y * cp - rz * sp
        rz2 = y * sp + rz * cp
        # Perspective divide
        cam_dist = 760.0
        denom = max(120.0, cam_dist + rz2)
        scale = (fov / denom) * self._zoom
        return cx + rx * scale, cy + ry * scale, rz2, scale

    def _hit_test(self, pos: QPointF) -> int | None:
        # Check front-most nodes first
        for idx, sx, sy, _depth, rad in reversed(self._projected):
            dx = pos.x() - sx
            dy = pos.y() - sy
            if dx * dx + dy * dy <= max(10.0, rad + 4.0) ** 2:
                return idx
        return None

    def mousePressEvent(self, event) -> None:  # noqa: N802
        self._last_pos = event.position()
        if event.button() == Qt.RightButton or (event.button() == Qt.LeftButton and (event.modifiers() & Qt.ShiftModifier)):
            self._drag_mode = "pan"
            self.setCursor(Qt.ClosedHandCursor)
        elif event.button() == Qt.LeftButton:
            hit = self._hit_test(event.position())
            if hit is not None:
                self._selected_idx = hit
                if self._on_select:
                    self._on_select(self._nodes[hit])
                self.update()
            self._drag_mode = "orbit"
            self.setCursor(Qt.ClosedHandCursor)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        pos = event.position()
        if self._drag_mode == "orbit":
            dx = pos.x() - self._last_pos.x()
            dy = pos.y() - self._last_pos.y()
            self._yaw += dx * 0.0085
            self._pitch = max(-0.2, min(1.52, self._pitch + dy * 0.0075))
            self._last_pos = pos
            self.update()
            return
        if self._drag_mode == "pan":
            self._pan += (pos - self._last_pos)
            self._last_pos = pos
            self.update()
            return
        hit = self._hit_test(pos)
        if hit != self._hover_idx:
            self._hover_idx = hit
            self.setCursor(Qt.PointingHandCursor if hit is not None else Qt.OpenHandCursor)
            self.update()

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        self._drag_mode = None
        hit = self._hit_test(event.position())
        self.setCursor(Qt.PointingHandCursor if hit is not None else Qt.OpenHandCursor)

    def wheelEvent(self, event) -> None:  # noqa: N802
        self.zoom_by(1.14 if event.angleDelta().y() > 0 else 0.88)

    def hideEvent(self, event) -> None:  # noqa: N802
        self._orbit_timer.stop()
        super().hideEvent(event)

    def _draw_3d_sphere(self, painter: QPainter, x: float, y: float, r: float, base_col: QColor, highlight: bool = False) -> None:
        grad = QRadialGradient(QPointF(x - r * 0.32, y - r * 0.32), r * 1.28)
        lighter = base_col.lighter(165)
        darker = base_col.darker(185)
        grad.setColorAt(0.0, QColor("#FFFFFF") if highlight else lighter)
        grad.setColorAt(0.32, base_col)
        grad.setColorAt(1.0, darker)
        painter.setBrush(QBrush(grad))
        pen_col = QColor("#F8FAFC") if highlight else base_col.darker(130)
        painter.setPen(QPen(pen_col, 1.8 if highlight else 0.9))
        painter.drawEllipse(QPointF(x, y), r, r)

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w, h = float(self.width()), float(self.height())
        # Deep cyber background gradient
        bg = QLinearGradient(0, 0, 0, h)
        bg.setColorAt(0.0, QColor("#050B18"))
        bg.setColorAt(0.55, QColor("#0B1629"))
        bg.setColorAt(1.0, QColor("#071020"))
        painter.fillRect(self.rect(), bg)

        cx = w / 2.0 + self._pan.x()
        cy = h / 2.0 + self._pan.y() + 6.0
        fov = min(w, h) * 1.98

        # 1. Subtle 3D perspective floor grid (gives immediate spatial depth!)
        floor_y = 115.0
        grid_pen = QPen(QColor(56, 189, 248, 24), 1.0)
        painter.setPen(grid_pen)
        grid_span = 320.0
        step = 64.0
        v = -grid_span
        while v <= grid_span:
            p1 = self._project(v, floor_y, -grid_span, cx, cy, fov)
            p2 = self._project(v, floor_y, grid_span, cx, cy, fov)
            painter.drawLine(QPointF(p1[0], p1[1]), QPointF(p2[0], p2[1]))
            p3 = self._project(-grid_span, floor_y, v, cx, cy, fov)
            p4 = self._project(grid_span, floor_y, v, cx, cy, fov)
            painter.drawLine(QPointF(p3[0], p3[1]), QPointF(p4[0], p4[1]))
            v += step

        # 2. Orbit guide rings
        for ring_r, ring_y, alpha in ((150.0, 0.0, 48), (275.0, -10.0, 26)):
            ring_pen = QPen(QColor(56, 189, 248, alpha), 1.0, Qt.DashLine)
            painter.setPen(ring_pen)
            prev_pt = None
            segs = 48
            for s in range(segs + 1):
                ang = (2.0 * math.pi * s) / segs
                px, py, _dz, _sc = self._project(ring_r * math.cos(ang), ring_y, ring_r * math.sin(ang), cx, cy, fov)
                cur = QPointF(px, py)
                if prev_pt is not None:
                    painter.drawLine(prev_pt, cur)
                prev_pt = cur

        # 3. Project all nodes
        proj_map: dict[int, tuple[float, float, float, float]] = {}
        self._projected = []
        for idx, n in enumerate(self._nodes):
            px, py, dz, sc = self._project(n["x"], n["y"], n["z"], cx, cy, fov)
            rad = max(5.0, float(n.get("radius", 10.0)) * sc * 0.92)
            proj_map[idx] = (px, py, dz, rad)
            self._projected.append((idx, px, py, dz, rad))

        # 4. Draw depth-faded 3D edges
        focus_idx = self._hover_idx if self._hover_idx is not None else self._selected_idx
        for a, b in self._edges:
            if a not in proj_map or b not in proj_map:
                continue
            ax, ay, adz, _ar = proj_map[a]
            bx, by, bdz, _br = proj_map[b]
            active_edge = focus_idx is not None and (a == focus_idx or b == focus_idx)
            avg_z = (adz + bdz) / 2.0
            depth_t = max(0.25, min(1.0, 1.0 - (avg_z + 280.0) / 760.0))
            if active_edge:
                pen = QPen(QColor(56, 189, 248, 230), 2.2)
            else:
                nb = self._nodes[b]
                ecol = QColor(STATUS_COLORS.get(nb.get("status_color", "known"), "#38BDF8"))
                ecol.setAlpha(int(120 * depth_t))
                pen = QPen(ecol, 1.35 if nb.get("tier") == "hub" else 0.95)
            painter.setPen(pen)
            painter.drawLine(QPointF(ax, ay), QPointF(bx, by))

        # 5. Draw soft floor drop shadows + Z-sorted 3D spheres
        self._projected.sort(key=lambda item: item[3], reverse=True)  # back-to-front
        label_font_sm = QFont("Segoe UI", max(7, int(7.5 * min(1.25, max(0.85, self._zoom)))))
        label_font_hub = QFont("Segoe UI", max(8, int(8.5 * min(1.3, max(0.85, self._zoom)))), QFont.Bold)
        label_font_root = QFont("Segoe UI", max(9, int(9.5 * min(1.3, max(0.85, self._zoom)))), QFont.Bold)

        for idx, sx, sy, dz, rad in self._projected:
            n = self._nodes[idx]
            tier = n.get("tier", "leaf")
            base = QColor(STATUS_COLORS.get(n.get("status_color", "pending"), "#F59E0B"))
            is_hi = idx == self._hover_idx or idx == self._selected_idx
            depth_t = max(0.45, min(1.0, 1.0 - (dz + 280.0) / 780.0))
            if not is_hi:
                base.setAlpha(int(255 * (0.55 + 0.45 * depth_t)))

            # Subtle shadow projected onto floor
            shx, shy, _sdz, _ssc = self._project(n["x"], floor_y, n["z"], cx, cy, fov)
            sh_grad = QRadialGradient(QPointF(shx, shy), rad * 0.95)
            sh_grad.setColorAt(0.0, QColor(0, 0, 0, 95))
            sh_grad.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.setBrush(QBrush(sh_grad))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(shx, shy), rad * 0.9, rad * 0.36)

            # Outer glow for root / hub / hovered node
            if tier in ("root", "hub") or is_hi:
                glow = QRadialGradient(QPointF(sx, sy), rad * 2.1)
                gcol = QColor(base)
                gcol.setAlpha(120 if is_hi else (85 if tier == "root" else 55))
                glow.setColorAt(0.0, gcol)
                glow.setColorAt(1.0, QColor(0, 0, 0, 0))
                painter.setBrush(QBrush(glow))
                painter.setPen(Qt.NoPen)
                painter.drawEllipse(QPointF(sx, sy), rad * 2.1, rad * 2.1)

            self._draw_3d_sphere(painter, sx, sy, rad, base, highlight=is_hi)

            # Smart label visibility (clean uncluttered 3D galaxy; hover/select or zoom in to inspect every leaf!)
            show_label = (
                tier in ("root", "hub")
                or is_hi
                or (n.get("_is_net") and self._zoom >= 1.25)
                or (self._zoom >= 1.55 and n.get("role") in ("external_usb", "network"))
                or (self._zoom >= 2.0)
            )
            if show_label:
                raw_lbl = str(n.get("label", ""))
                lbl = raw_lbl if (is_hi or tier in ("root", "hub") or len(raw_lbl) <= 18) else raw_lbl[:16] + ".."
                painter.setFont(label_font_root if tier == "root" else (label_font_hub if tier == "hub" else label_font_sm))
                if tier == "root":
                    painter.setPen(QColor("#E0F2FE"))
                    painter.drawText(QRectF(sx - 72, sy + rad + 4, 144, 18), Qt.AlignCenter, lbl)
                else:
                    # Subtle dark pill behind text for crisp readability over lines
                    tw = painter.fontMetrics().horizontalAdvance(lbl) + 8
                    tx, ty = sx - tw / 2.0, sy + rad + 3
                    painter.setBrush(QBrush(QColor(5, 11, 24, 180)))
                    painter.setPen(Qt.NoPen)
                    painter.drawRoundedRect(QRectF(tx, ty, tw, 15), 3, 3)
                    painter.setPen(QColor("#F8FAFC") if is_hi else QColor("#CBD5E1"))
                    painter.drawText(QRectF(tx, ty, tw, 15), Qt.AlignCenter, lbl)

        # 6. Floating hover info card (never clipped)
        if self._hover_idx is not None and 0 <= self._hover_idx < len(self._nodes):
            hn = self._nodes[self._hover_idx]
            lines = [
                f"{hn.get('label', 'Device')}",
                f"Role: {hn.get('role_label', hn.get('tier', '-'))}  |  Status: {hn.get('status_text', '-')}",
            ]
            if hn.get("detail"):
                lines.append(str(hn["detail"]))
            painter.setFont(QFont("Segoe UI", 8))
            fm = painter.fontMetrics()
            box_w = max(fm.horizontalAdvance(ln) for ln in lines) + 20
            box_h = len(lines) * 16 + 12
            bx = 12
            by = 12
            painter.setBrush(QBrush(QColor(15, 23, 42, 235)))
            painter.setPen(QPen(QColor("#38BDF8"), 1.0))
            painter.drawRoundedRect(QRectF(bx, by, box_w, box_h), 6, 6)
            for i, ln in enumerate(lines):
                painter.setPen(QColor("#38BDF8") if i == 0 else QColor("#E2E8F0"))
                painter.drawText(QRectF(bx + 10, by + 6 + i * 16, box_w - 20, 16), Qt.AlignVCenter | Qt.AlignLeft, ln)

        # Tiny camera hint in bottom-right corner
        painter.setFont(QFont("Segoe UI", 7))
        painter.setPen(QColor(148, 163, 184, 160))
        painter.drawText(QRectF(0, h - 18, w - 10, 16), Qt.AlignRight | Qt.AlignVCenter, "Left-drag: 3D Rotate  •  Right-drag / Shift+drag: Pan  •  Scroll: Zoom")


class DeviceRelationshipMapWidget(QWidget):
    """Dual Tree View + Interactive 3D-style Orbital Graph View showing evidence-supported relationships."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_args: tuple[str, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]] | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)

        bar = QHBoxLayout()
        legend = QLabel("● Green: Approved  ● Cyan: Hub  ● Amber: Unreviewed  ● Red: Restricted  ● Indigo: LAN Neighbor  ● Gray: Offline")
        legend.setStyleSheet("color: #94A3B8; font-size: 11px;")
        bar.addWidget(legend)
        bar.addStretch()

        self.chk_physical_only = QCheckBox("Physical Only")
        self.chk_physical_only.setChecked(True)
        self.chk_physical_only.toggled.connect(self._repopulate_from_cache)
        bar.addWidget(self.chk_physical_only)

        self.chk_orbit = QCheckBox("Auto-Rotate")
        self.chk_orbit.toggled.connect(lambda on: self.graph.set_auto_orbit(on))
        bar.addWidget(self.chk_orbit)

        b_zi = QPushButton("Zoom +")
        b_zo = QPushButton("Zoom -")
        b_top = QPushButton("2D Top")
        b_rst = QPushButton("Reset 3D")
        b_zi.clicked.connect(lambda: self.graph.zoom_by(1.22))
        b_zo.clicked.connect(lambda: self.graph.zoom_by(0.82))
        b_top.clicked.connect(lambda: self.graph.top_down_view())
        b_rst.clicked.connect(lambda: self.graph.reset_view())
        for b in (b_zi, b_zo, b_top, b_rst):
            bar.addWidget(b)
        lay.addLayout(bar)

        self.lbl_selected = QLabel("Click any 3D node to inspect its details.")
        self.lbl_selected.setStyleSheet("color: #CBD5E1; font-size: 11px; padding: 2px 4px;")

        self.tabs = QTabWidget()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Asset / Bus / Device", "Category", "Approval", "Status"])
        self.tree.setColumnWidth(0, 320)
        self.graph = _GraphCanvas(on_select=self._on_node_selected)
        self.tabs.addTab(self.graph, "3D Graph View")
        self.tabs.addTab(self.tree, "Tree View")
        lay.addWidget(self.tabs, 1)
        lay.addWidget(self.lbl_selected)

    def _on_node_selected(self, node: dict[str, Any]) -> None:
        self.lbl_selected.setText(
            f"Selected: {node.get('label', '-')}  |  Role: {node.get('role_label', '-')}  |  "
            f"Status: {node.get('status_text', '-')}  |  {node.get('detail', '')}"
        )

    def _repopulate_from_cache(self) -> None:
        if self._last_args:
            ep, devs, infra, net = self._last_args
            self.populate(ep, devs, infra, network_assets=net)

    def populate(
        self,
        endpoint_name: str,
        devices: list[dict[str, Any]],
        infra_assets: list[dict[str, Any]] | None = None,
        network_assets: list[dict[str, Any]] | None = None,
    ) -> None:
        infra_list = list(infra_assets or [])
        net_list = list(network_assets or [])
        self._last_args = (endpoint_name, list(devices), infra_list, net_list)

        physical_only = self.chk_physical_only.isChecked()
        annotated = annotate_devices(devices)
        shown_devs = [
            d for d in annotated
            if (not physical_only or d["_role"] not in ("child_interface", "duplicate_path"))
        ]

        # ---- TREE VIEW ----
        self.tree.clear()
        org_item = QTreeWidgetItem(["Centorion Consultancies", "organization", "-", "active"])
        ep_item = QTreeWidgetItem([endpoint_name, "endpoint", "approved", "active"])
        org_item.addChild(ep_item)

        if net_list:
            net_root = QTreeWidgetItem([f"LAN Neighbors (ARP Table: {len(net_list)})", "lan", "-", "observed"])
            for na in net_list:
                tag = "randomized MAC" if na.get("is_randomized_mac") else "dynamic ARP"
                net_root.addChild(QTreeWidgetItem([
                    f"{na.get('ip_address', '?')} ({na.get('mac_address', '?')})",
                    tag,
                    str(na.get("approval_status", "unreviewed")),
                    str(na.get("state", "recently_observed")),
                ]))
            ep_item.addChild(net_root)

        if infra_list:
            inf_root = QTreeWidgetItem(["Managed Network Infrastructure", "infrastructure", "-", f"{len(infra_list)} assets"])
            for a in infra_list:
                inf_root.addChild(QTreeWidgetItem([a.get("name", ""), a.get("asset_type", "router"), "-", a.get("config_integrity_status", "unverified")]))
            org_item.addChild(inf_root)

        by_bus: dict[str, list[dict[str, Any]]] = {}
        for d in shown_devs:
            bus = str(d.get("bus_type") or "System")
            by_bus.setdefault(bus, []).append(d)

        for bus in sorted(by_bus):
            bus_node = QTreeWidgetItem([f"{bus} Bus ({len(by_bus[bus])})", "bus", "-", "observed"])
            for d in by_bus[bus]:
                bus_node.addChild(QTreeWidgetItem([
                    str(d.get("_friendly_name") or d.get("name")),
                    str(d.get("_friendly_class") or d.get("hardware_class")),
                    str(d.get("approval_status")),
                    "connected" if d.get("connected", 1) else "offline",
                ]))
            ep_item.addChild(bus_node)

        self.tree.addTopLevelItem(org_item)
        self.tree.expandToDepth(2)

        # ---- 3D ORBITAL GRAPH VIEW ----
        nodes: list[dict[str, Any]] = [
            {
                "label": endpoint_name,
                "tier": "root",
                "role_label": "Managed Endpoint",
                "status_color": "endpoint",
                "status_text": "online",
                "detail": f"{len(shown_devs)} devices • {len(net_list)} LAN neighbors",
                "radius": 24.0,
                "x": 0.0, "y": 0.0, "z": 0.0,
            }
        ]
        edges: list[tuple[int, int]] = []

        # Group devices into clean 3D orbital hubs
        groups: list[tuple[str, str, list[dict[str, Any]]]] = []
        ext_usb = [d for d in shown_devs if d["_role"] == "external_usb"]
        int_usb = [d for d in shown_devs if d["_role"] == "internal_usb"]
        bt_devs = [d for d in shown_devs if d["_role"] == "bluetooth_profile"]
        net_devs = [d for d in shown_devs if d["_role"] == "network"]
        sys_devs = [d for d in shown_devs if d["_role"] in ("internal_system", "unknown", "child_interface", "duplicate_path")]

        if ext_usb or int_usb:
            groups.append(("USB Hub", "hub", ext_usb + int_usb))
        if net_list or net_devs:
            lan_items: list[dict[str, Any]] = []
            for na in net_list:
                lan_items.append({
                    "_is_net": True,
                    "_friendly_name": str(na.get("ip_address") or "LAN Host"),
                    "_role": "network",
                    "_role_label": "LAN Neighbor (ARP)",
                    "approval_status": na.get("approval_status", "unreviewed"),
                    "connected": 1,
                    "detail": f"MAC: {na.get('mac_address', '?')} • Last: {str(na.get('last_observed', ''))[:16].replace('T', ' ')}",
                })
            groups.append(("LAN / Network", "network", lan_items + net_devs))
        if bt_devs:
            groups.append(("Bluetooth", "hub", bt_devs))
        if sys_devs:
            groups.append(("Internal PC", "hub", sys_devs[:20]))

        num_g = max(1, len(groups))
        hub_r = 185.0
        for g_idx, (g_label, g_color, items) in enumerate(groups):
            ga = (2.0 * math.pi * g_idx) / num_g - math.pi / 4.0
            hx = hub_r * math.cos(ga)
            hz = hub_r * math.sin(ga)
            hy = -16.0 if g_idx % 2 == 0 else 16.0
            hub_node_idx = len(nodes)
            nodes.append({
                "label": f"{g_label} ({len(items)})",
                "tier": "hub",
                "role_label": "Device Group Hub",
                "status_color": g_color,
                "status_text": f"{len(items)} items",
                "detail": f"Grouped under {endpoint_name}",
                "radius": 14.5,
                "x": hx, "y": hy, "z": hz,
            })
            edges.append((0, hub_node_idx))

            # Place child devices on a tilted 3D mini-orbit around their hub (no overlaps!)
            cnt = len(items)
            for i, d in enumerate(items[:18]):
                local_a = (2.0 * math.pi * i) / max(1, cnt)
                sub_r = 88.0 if cnt <= 8 else (106.0 if i % 2 == 0 else 72.0)
                lx = hx + sub_r * math.cos(local_a + ga * 0.3)
                lz = hz + sub_r * math.sin(local_a + ga * 0.3)
                ly = hy + 38.0 * math.sin(local_a * 2.0 + g_idx)
                if d.get("_is_net"):
                    col = "network"
                    st_txt = "ARP observed"
                    det = d.get("detail", "")
                elif not d.get("connected", 1):
                    col = "offline"
                    st_txt = "offline"
                    det = str(d.get("_explanation", ""))
                elif d.get("approval_status") == "restricted":
                    col = "alert"
                    st_txt = "restricted"
                    det = str(d.get("_explanation", ""))
                elif d.get("approval_status") == "approved":
                    col = "approved"
                    st_txt = "approved"
                    det = str(d.get("_explanation", ""))
                else:
                    col = "pending"
                    st_txt = "unreviewed"
                    det = str(d.get("_explanation", ""))
                leaf_idx = len(nodes)
                nodes.append({
                    "label": str(d.get("_friendly_name") or d.get("name") or "Device"),
                    "tier": "leaf",
                    "role": d.get("_role", ""),
                    "role_label": str(d.get("_role_label") or d.get("hardware_class") or "-"),
                    "status_color": col,
                    "status_text": st_txt,
                    "detail": det,
                    "radius": 9.8 if d.get("_role") in ("external_usb", "network") else 7.4,
                    "x": lx, "y": ly, "z": lz,
                })
                edges.append((hub_node_idx, leaf_idx))

        self.graph.set_graph(endpoint_name, nodes, edges)
