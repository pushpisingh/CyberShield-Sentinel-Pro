"""Enterprise dark and light Qt stylesheets matching Section 16 color tokens."""

from __future__ import annotations

from cybershield.core.constants import DARK_PALETTE, LIGHT_PALETTE


def build_stylesheet(theme: str = "dark") -> str:
    p = DARK_PALETTE if theme == "dark" else LIGHT_PALETTE
    return f"""
QMainWindow, QWidget {{
    background-color: {p['background']};
    color: {p['text']};
    font-family: "Segoe UI", "Inter", "Noto Sans", Arial, sans-serif;
    font-size: 13px;
}}
#Sidebar {{
    background-color: {p['sidebar']};
    border-right: 1px solid {p['border']};
}}
#TopBar {{
    background-color: {p['sidebar']};
    border-bottom: 1px solid {p['border']};
}}
#BrandTitle {{
    font-size: 15px;
    font-weight: 700;
    color: {p['primary']};
}}
#BrandSub {{
    font-size: 11px;
    color: {p['text_secondary']};
}}
QListWidget#NavList {{
    background-color: {p['sidebar']};
    border: none;
    outline: 0;
    padding: 4px;
}}
QListWidget#NavList::item {{
    padding: 8px 12px;
    margin: 1px 4px;
    border-radius: 6px;
    color: {p['text_secondary']};
    font-size: 12px;
}}
QListWidget#NavList::item:hover {{
    background-color: {p['panel']};
    color: {p['text']};
}}
QListWidget#NavList::item:selected {{
    background-color: {p['panel_alt']};
    color: {p['primary']};
    font-weight: 600;
    border-left: 3px solid {p['primary']};
}}
QFrame#Card, QFrame#Panel {{
    background-color: {p['panel']};
    border: 1px solid {p['border']};
    border-radius: 8px;
}}
QLabel#CardValue {{
    font-size: 24px;
    font-weight: 700;
    color: {p['text']};
}}
QLabel#CardLabel {{
    font-size: 11px;
    color: {p['text_secondary']};
    font-weight: 600;
}}
QLabel#PageTitle {{
    font-size: 20px;
    font-weight: 700;
    color: {p['text']};
}}
QLabel#PageSub {{
    font-size: 12px;
    color: {p['text_secondary']};
}}
QPushButton {{
    background-color: {p['panel_alt']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 600;
}}
QPushButton:hover {{
    border-color: {p['primary']};
    color: {p['primary']};
}}
QPushButton#PrimaryBtn {{
    background-color: {p['primary']};
    color: #080F1E;
    border: none;
}}
QPushButton#PrimaryBtn:hover {{
    background-color: #7DD3FC;
    color: #080F1E;
}}
QPushButton#DangerBtn {{
    background-color: {p['critical']};
    color: #FFFFFF;
    border: none;
}}
QPushButton#SuccessBtn {{
    background-color: {p['success']};
    color: #080F1E;
    border: none;
}}
QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit {{
    background-color: {p['background']};
    color: {p['text']};
    border: 1px solid {p['border']};
    border-radius: 6px;
    padding: 5px 10px;
    selection-background-color: {p['primary']};
}}
QTableWidget {{
    background-color: {p['panel']};
    alternate-background-color: {p['sidebar']};
    color: {p['text']};
    gridline-color: {p['border']};
    border: 1px solid {p['border']};
    border-radius: 6px;
}}
QTableWidget::item:selected {{
    background-color: {p['panel_alt']};
    color: {p['primary']};
}}
QHeaderView::section {{
    background-color: {p['sidebar']};
    color: {p['primary']};
    padding: 6px 8px;
    border: none;
    border-bottom: 1px solid {p['border']};
    border-right: 1px solid {p['border']};
    font-weight: 600;
    font-size: 12px;
}}
QTabWidget::pane {{
    border: 1px solid {p['border']};
    background-color: {p['panel']};
    border-radius: 6px;
}}
QTabBar::tab {{
    background-color: {p['sidebar']};
    color: {p['text_secondary']};
    padding: 7px 14px;
    border: 1px solid {p['border']};
    border-bottom: none;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}}
QTabBar::tab:selected {{
    background-color: {p['panel']};
    color: {p['primary']};
    font-weight: 600;
}}
QScrollBar:vertical {{
    background: {p['background']};
    width: 10px;
}}
QScrollBar::handle:vertical {{
    background: {p['border']};
    border-radius: 5px;
    min-height: 24px;
}}
QStatusBar {{
    background-color: {p['sidebar']};
    color: {p['text_secondary']};
    border-top: 1px solid {p['border']};
}}
"""
