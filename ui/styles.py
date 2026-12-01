"""Colour palette and Qt style sheet."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

BACKGROUND = "#15171a"
SIDEBAR = "#111316"
PANEL = "#1b1e22"
PANEL_ALT = "#1f2227"
RAISED = "#262a30"
BORDER = "#2c3036"
BORDER_STRONG = "#3a3f47"
TEXT = "#d8dbe0"
TEXT_BRIGHT = "#f0f2f4"
MUTED = "#8c939d"
ACCENT = "#4c8dd6"
ACCENT_HOVER = "#5c9ae0"
SELECTION = "#233a55"
RED = "#e2685f"
ORANGE = "#dc9a4a"
GREEN = "#5fb07e"

CHECK_ICON = (Path(__file__).parent / "assets" / "check.svg").as_posix()

LEVEL_COLOURS = {"high": RED, "medium": ORANGE, "low": MUTED}

STYLE_SHEET = f"""
QWidget {{ color: {TEXT}; font-size: 13px; }}
QMainWindow, QDialog, QMessageBox, #page {{ background: {BACKGROUND}; }}
QToolTip {{ background: {RAISED}; color: {TEXT}; border: 1px solid {BORDER_STRONG};
    padding: 4px 6px; }}

#sidebar {{ background: {SIDEBAR}; border-right: 1px solid {BORDER}; }}
#brand {{ font-size: 15px; font-weight: 700; letter-spacing: 2px; color: {TEXT_BRIGHT}; }}
#nav {{ text-align: left; padding: 8px 10px; border: none; border-radius: 4px;
    background: transparent; color: {MUTED}; }}
#nav:hover {{ background: {PANEL}; color: {TEXT}; }}
#nav:checked {{ background: {RAISED}; color: {TEXT_BRIGHT}; }}
#nav:focus {{ border: 1px solid {ACCENT}; }}

#title {{ font-size: 19px; font-weight: 600; color: {TEXT_BRIGHT}; }}
#subtitle, #muted {{ color: {MUTED}; }}
#section {{ font-size: 11px; font-weight: 700; letter-spacing: 1px; color: {MUTED}; }}
#mono {{ font-family: Menlo; font-size: 11px; }}
#statValue {{ font-size: 22px; font-weight: 600; color: {TEXT_BRIGHT}; }}
#headline {{ font-size: 15px; font-weight: 600; color: {TEXT_BRIGHT}; }}

#panel {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 4px; }}
#divider {{ background: {BORDER}; max-width: 1px; min-width: 1px; border: none; }}

QPushButton {{ background: {RAISED}; border: 1px solid {BORDER_STRONG};
    border-radius: 4px; padding: 6px 12px; min-height: 16px; }}
QPushButton:hover {{ background: #2e333a; border-color: #474d56; }}
QPushButton:pressed {{ background: #22262b; }}
QPushButton:focus {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: #5d636c; background: {PANEL}; border-color: {BORDER}; }}
QPushButton#primary {{ background: #2f6cad; border-color: #3f7fc4; color: white; }}
QPushButton#primary:hover {{ background: #3877bb; }}
QPushButton#primary:disabled {{ background: {PANEL}; color: #5d636c;
    border-color: {BORDER}; }}
QPushButton#danger {{ color: {RED}; }}
QPushButton#danger:disabled {{ color: #5d636c; }}

QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateEdit, QPlainTextEdit {{
    background: {PANEL}; border: 1px solid {BORDER_STRONG}; border-radius: 4px;
    padding: 4px 8px; min-height: 18px; selection-background-color: {SELECTION}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus,
QDateEdit:focus, QPlainTextEdit:focus {{ border-color: {ACCENT}; }}
/* The text field inside a spin box or date editor must not be styled twice. */
QAbstractSpinBox QLineEdit {{ background: transparent; border: none; padding: 0;
    min-height: 0; }}
/* Typing, arrow keys and the scroll wheel adjust numbers; the tiny arrows are hidden.
   (QAbstractSpinBox.NoButtons collapses the text field under a style sheet.) */
QSpinBox::up-button, QSpinBox::down-button, QDoubleSpinBox::up-button,
QDoubleSpinBox::down-button {{ width: 0; border: none; }}
QComboBox QAbstractItemView {{ background: {PANEL_ALT}; border: 1px solid {BORDER_STRONG};
    selection-background-color: {SELECTION}; outline: none; }}

QTableView {{ background: {PANEL}; alternate-background-color: {PANEL_ALT};
    border: 1px solid {BORDER}; border-radius: 4px; gridline-color: transparent;
    selection-background-color: {SELECTION}; outline: none; }}
QTableView::item {{ padding: 0 8px; border-bottom: 1px solid #23272c; }}
QTableView::item:selected {{ background: {SELECTION}; }}
QHeaderView {{ background: {PANEL}; }}
QHeaderView::section {{ background: {PANEL}; color: {MUTED}; border: none;
    border-bottom: 1px solid {BORDER_STRONG}; padding: 6px 8px; font-size: 11px;
    font-weight: 700; }}

QScrollArea {{ border: none; background: transparent; }}
#scrollBody {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle {{ background: #3b4048; border-radius: 4px; margin: 1px;
    min-height: 24px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}

QSplitter::handle {{ background: transparent; }}
QSplitter::handle:horizontal {{ width: 8px; }}
QSplitter::handle:vertical {{ height: 8px; }}

QCheckBox {{ spacing: 8px; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border-radius: 3px;
    border: 1px solid #565d67; background: {PANEL}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT};
    image: url("{CHECK_ICON}"); }}
QCheckBox::indicator:focus {{ border-color: {TEXT_BRIGHT}; }}

QProgressBar {{ background: {RAISED}; border: none; border-radius: 2px;
    max-height: 4px; min-height: 4px; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 2px; }}
#statusBar {{ background: {SIDEBAR}; border-top: 1px solid {BORDER}; }}
"""


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    palette = QPalette()
    roles = {
        QPalette.Window: BACKGROUND,
        QPalette.WindowText: TEXT,
        QPalette.Base: PANEL,
        QPalette.AlternateBase: PANEL_ALT,
        QPalette.Text: TEXT,
        QPalette.Button: RAISED,
        QPalette.ButtonText: TEXT,
        QPalette.Highlight: SELECTION,
        QPalette.HighlightedText: TEXT_BRIGHT,
        QPalette.PlaceholderText: MUTED,
        QPalette.ToolTipBase: RAISED,
        QPalette.ToolTipText: TEXT,
        QPalette.Link: ACCENT,
    }
    for role, colour in roles.items():
        palette.setColor(role, QColor(colour))
    for role in (QPalette.Text, QPalette.ButtonText, QPalette.WindowText):
        palette.setColor(QPalette.Disabled, role, QColor("#5d636c"))
    app.setPalette(palette)
    app.setStyleSheet(STYLE_SHEET)
