"""Lightweight native QPainter dashboard widgets (zero WebEngine / Chromium overhead)."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget


class SummaryCard(QFrame):
    clicked = Signal()

    def __init__(
        self,
        label: str,
        value: str = "0",
        accent: str = "#38BDF8",
        subtitle: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumWidth(136)
        self.setMinimumHeight(58)
        self.setMaximumHeight(68)
        self._accent = accent
        self._clickable = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(1)

        self.accent_bar = QFrame()
        self.accent_bar.setFixedHeight(2)
        self.accent_bar.setStyleSheet(f"background-color: {accent}; border-radius: 1px; border: none;")
        layout.addWidget(self.accent_bar)

        self.lbl_title = QLabel(label)
        self.lbl_title.setObjectName("CardLabel")
        self.lbl_title.setStyleSheet("font-size: 10px; font-weight: 600; border: none;")
        layout.addWidget(self.lbl_title)

        self.lbl_value = QLabel(value)
        self.lbl_value.setObjectName("CardValue")
        self.lbl_value.setStyleSheet(f"color: {accent}; font-size: 18px; font-weight: 700; border: none;")
        layout.addWidget(self.lbl_value)

        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setStyleSheet("color: #94A3B8; font-size: 9px; border: none;")
        self.lbl_sub.setVisible(bool(subtitle))
        layout.addWidget(self.lbl_sub)

    def set_value(self, value: str | int, subtitle: str | None = None) -> None:
        self.lbl_value.setText(str(value))
        if subtitle is not None:
            self.lbl_sub.setText(subtitle)
            self.lbl_sub.setVisible(bool(subtitle))

    def set_clickable(self, enabled: bool = True) -> None:
        self._clickable = enabled
        self.setCursor(Qt.PointingHandCursor if enabled else Qt.ArrowCursor)

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if self._clickable and event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class StatusBadge(QLabel):
    def __init__(self, text: str, color: str = "#22C55E", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.set_badge(text, color)

    def set_badge(self, text: str, color: str) -> None:
        self.setText(f"  {text}  ")
        self.setStyleSheet(
            f"background-color: {color}26; color: {color}; border: 1px solid {color};"
            f"border-radius: 10px; font-size: 11px; font-weight: 700; padding: 2px 6px;"
        )


class MiniBarChart(QFrame):
    """Compact native QPainter horizontal bar chart for distributions (CPU/RAM minimal)."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self.title = title
        self.data: list[tuple[str, int, str]] = []
        self.setMinimumHeight(132)
        self.setMaximumHeight(152)

    def set_data(self, items: list[tuple[str, int, str]]) -> None:
        self.data = items
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        painter.setPen(QColor("#38BDF8"))
        title_font = QFont("Segoe UI", 9, QFont.Bold)
        painter.setFont(title_font)
        painter.drawText(10, 17, self.title)

        if not self.data:
            painter.setPen(QColor("#94A3B8"))
            painter.setFont(QFont("Segoe UI", 8))
            painter.drawText(10, 40, "No observations recorded yet.")
            return

        max_val = max((v for _, v, _ in self.data), default=1) or 1
        y = 24
        count = min(8, len(self.data))
        avail_h = max(48, self.height() - 30)
        row_h = max(13, min(20, avail_h // max(1, count)))
        label_w = 144
        bar_area_w = max(60, self.width() - label_w - 46)

        painter.setFont(QFont("Segoe UI", 8))
        for label, value, color_hex in self.data[:8]:
            painter.setPen(QColor("#CBD5E1"))
            short = label if len(label) <= 18 else label[:16] + ".."
            painter.drawText(10, y, label_w - 16, row_h, Qt.AlignVCenter | Qt.AlignLeft, short)

            # track
            bar_h = max(7, row_h - 5)
            painter.fillRect(label_w, y + 2, bar_area_w, bar_h, QColor("#0E1728"))
            # bar
            fill_w = int((value / max_val) * bar_area_w)
            if value > 0 and fill_w < 4:
                fill_w = 4
            painter.fillRect(label_w, y + 2, fill_w, bar_h, QColor(color_hex))

            painter.setPen(QColor("#F1F5F9"))
            painter.drawText(label_w + bar_area_w + 6, y + row_h - 3, str(value))
            y += row_h
