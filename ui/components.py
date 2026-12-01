"""Small widgets, icons and formatting shared by the pages.

File names and paths are untrusted text, so every label that can show them is
forced to plain text and every tool tip is escaped.
"""

from __future__ import annotations

import html
from datetime import datetime, timedelta, timezone
from typing import Callable, Sequence

from PySide6.QtCore import QAbstractTableModel, QByteArray, QDate, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDateEdit,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from app.models import Event, parse_timestamp, to_timestamp

from . import styles

_ICON_PATHS = {
    "overview": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" '
    'width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>'
    '<rect x="14" y="14" width="7" height="7" rx="1"/>',
    "folders": '<path d="M3 6a1 1 0 0 1 1-1h5l2 2.5h9a1 1 0 0 1 1 1V18a1 1 0 0 1-1 1H4'
    'a1 1 0 0 1-1-1z"/>',
    "activity": '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    "reports": '<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5M9 13h7M9 17h7"/>',
    "settings": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/>'
    '<circle cx="9" cy="17" r="2"/>',
    "shield": '<path d="M12 3l8 3v5c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6z"/>'
    '<path d="M8.5 12l2.5 2.5 4.5-5"/>',
}


def icon_pixmap(name: str, colour: str, size: int = 18) -> QPixmap:
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        f'stroke="{colour}" stroke-width="1.7" stroke-linecap="round" '
        f'stroke-linejoin="round">{_ICON_PATHS[name]}</svg>'
    )
    scale = 2
    pixmap = QPixmap(size * scale, size * scale)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(scale)
    return pixmap


def nav_icon(name: str) -> QIcon:
    icon = QIcon()
    icon.addPixmap(icon_pixmap(name, styles.MUTED), QIcon.Normal, QIcon.Off)
    icon.addPixmap(icon_pixmap(name, styles.ACCENT), QIcon.Normal, QIcon.On)
    return icon


# -- formatting -------------------------------------------------------------


def format_time(timestamp: str | None, seconds: bool = True) -> str:
    """Local time, with the date shortened when it is today."""
    if not timestamp:
        return "—"
    local = parse_timestamp(timestamp).astimezone()
    clock = local.strftime("%H:%M:%S" if seconds else "%H:%M")
    today = datetime.now().astimezone().date()
    if local.date() == today:
        return f"Today {clock}"
    if local.year == today.year:
        return f"{local.day} {local:%b} {clock}"
    return f"{local:%Y-%m-%d} {clock}"


def format_full_time(timestamp: str | None) -> str:
    if not timestamp:
        return "—"
    return parse_timestamp(timestamp).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def format_bytes(size: int | None) -> str:
    if size is None:
        return "—"
    value = float(size)
    for unit in ("bytes", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value):,} {unit}" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    return str(size)


def plural(count: int, word: str, many: str | None = None) -> str:
    return f"{count:,} {word if count == 1 else many or word + 's'}"


def safe_tooltip(text: str) -> str:
    return f"<qt>{html.escape(text)}</qt>"


def visible_text(text: str) -> str:
    """Show control and text-direction characters, which can disguise file names."""
    return "".join(
        c if c.isprintable() else f"\\u{ord(c):04x}" for c in text
    )


# -- widgets ----------------------------------------------------------------


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.PlainText)
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    return widget


def button(
    text: str, on_click: Callable | None = None, name: str = ""
) -> QPushButton:
    widget = QPushButton(text)
    widget.setCursor(Qt.PointingHandCursor)
    if name:
        widget.setObjectName(name)
    if on_click:
        widget.clicked.connect(lambda _checked=False: on_click())
    return widget


class Panel(QFrame):
    def __init__(self, margins: int = 14, spacing: int = 8) -> None:
        super().__init__()
        self.setObjectName("panel")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(margins, margins, margins, margins)
        self.body.setSpacing(spacing)


class Page(QWidget):
    """A titled page. Subclasses add widgets to ``self.body``."""

    def __init__(self, title: str, subtitle: str) -> None:
        super().__init__()
        self.setObjectName("page")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(22, 18, 22, 18)
        self.body.setSpacing(12)
        header = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(2)
        titles.addWidget(label(title, "title"))
        titles.addWidget(label(subtitle, "subtitle"))
        header.addLayout(titles, 1)
        self.header_actions = QHBoxLayout()
        header.addLayout(self.header_actions)
        self.body.addLayout(header)

    def refresh(self) -> None:
        raise NotImplementedError


class StatStrip(Panel):
    """A single compact row of labelled figures."""

    def __init__(self, captions: Sequence[str]) -> None:
        super().__init__(margins=0, spacing=0)
        row = QHBoxLayout()
        self.body.addLayout(row)
        self.values: list[QLabel] = []
        for index, caption in enumerate(captions):
            if index:
                divider = QFrame()
                divider.setObjectName("divider")
                row.addWidget(divider)
            cell = QVBoxLayout()
            cell.setContentsMargins(14, 10, 14, 10)
            cell.setSpacing(1)
            cell.addWidget(label(caption.upper(), "section"))
            value = label("0", "statValue")
            cell.addWidget(value)
            self.values.append(value)
            row.addLayout(cell, 1)

    def set_value(self, index: int, value: int, colour: str | None = None) -> None:
        widget = self.values[index]
        widget.setText(f"{value:,}")
        widget.setStyleSheet(f"color: {colour};" if colour and value else "")


# -- tables -----------------------------------------------------------------


class Column:
    def __init__(
        self,
        title: str,
        text: Callable[[object], str],
        width: int = 120,
        colour: Callable[[object], str | None] | None = None,
        tooltip: Callable[[object], str] | None = None,
        elide_middle: bool = False,
    ) -> None:
        self.title = title
        self.text = text
        self.width = width
        self.colour = colour
        self.tooltip = tooltip
        self.elide_middle = elide_middle


class RowModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[Column]) -> None:
        super().__init__()
        self.columns = list(columns)
        self.rows: list = []

    def set_rows(self, rows: Sequence) -> None:
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal:
            if role == Qt.DisplayRole:
                return self.columns[section].title.upper()
            if role == Qt.TextAlignmentRole:
                return int(Qt.AlignLeft | Qt.AlignVCenter)
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        column = self.columns[index.column()]
        if role == Qt.DisplayRole:
            return visible_text(column.text(row))
        if role == Qt.ForegroundRole and column.colour:
            colour = column.colour(row)
            return QColor(colour) if colour else None
        if role == Qt.ToolTipRole:
            text = column.tooltip(row) if column.tooltip else column.text(row)
            return safe_tooltip(visible_text(text))
        return None


class _MiddleElide(QStyledItemDelegate):
    """Keeps both the start and the end of a long path visible."""

    def initStyleOption(self, option, index) -> None:
        super().initStyleOption(option, index)
        option.textElideMode = Qt.ElideMiddle


class Table(QTableView):
    """Read-only, single-selection table bound to a :class:`RowModel`."""

    selection_changed = Signal(object)  # the selected row object or None
    row_activated = Signal(object)

    def __init__(
        self,
        columns: Sequence[Column],
        key: Callable[[object], object] = lambda row: row.id,
        placeholder: str = "Nothing to show",
        stretch: int = -1,
    ) -> None:
        super().__init__()
        self.rows_model = RowModel(columns)
        self._key = key
        self._placeholder = placeholder
        self._restoring = False
        self.setModel(self.rows_model)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setShowGrid(False)
        self.setAlternatingRowColors(True)
        self.setWordWrap(False)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(30)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionResizeMode(QHeaderView.Interactive)
        for position, column in enumerate(columns):
            self.setColumnWidth(position, column.width)
            if column.elide_middle:
                self.setItemDelegateForColumn(position, _MiddleElide(self))
        header.setSectionResizeMode(stretch % len(columns), QHeaderView.Stretch)
        self.selectionModel().selectionChanged.connect(self._emit_selection)
        self.doubleClicked.connect(
            lambda index: self.row_activated.emit(self.rows_model.rows[index.row()])
        )

    def selected_row(self):
        rows = self.selectionModel().selectedRows()
        return self.rows_model.rows[rows[0].row()] if rows else None

    def set_rows(self, rows: Sequence) -> None:
        """Replace the contents while keeping the current selection if possible."""
        selected = self.selected_row()
        wanted = self._key(selected) if selected is not None else None
        scroll = self.verticalScrollBar().value()
        self._restoring = True
        self.rows_model.set_rows(rows)
        if wanted is not None:
            self.select_key(wanted, reveal=False)
        self.verticalScrollBar().setValue(scroll)
        self._restoring = False
        self._emit_selection()
        self.viewport().update()

    def select_key(self, key: object, reveal: bool = True) -> bool:
        for position, row in enumerate(self.rows_model.rows):
            if self._key(row) == key:
                self.selectRow(position)
                if reveal:
                    self.scrollTo(self.rows_model.index(position, 0))
                return True
        return False

    def _emit_selection(self, *_args) -> None:
        if not self._restoring:
            self.selection_changed.emit(self.selected_row())

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if not self.rows_model.rows:
            painter = QPainter(self.viewport())
            painter.setPen(QColor(styles.MUTED))
            painter.drawText(
                self.viewport().rect().adjusted(16, 0, -16, 0),
                Qt.AlignCenter | Qt.TextWordWrap,
                self._placeholder,
            )


def event_columns(compact: bool = False) -> list[Column]:
    columns = [
        Column("Time", lambda e: format_time(e.detected_at, not compact),
               105 if compact else 132,
               tooltip=lambda e: format_full_time(e.detected_at)),
        Column("File", lambda e: e.filename, 150,
               tooltip=lambda e: f"{e.folder_path}/{e.rel_path}"),
        Column("Event", lambda e: e.event_type.label, 82 if compact else 90),
        Column("Priority", lambda e: f"● {e.priority.label}", 80,
               colour=lambda e: styles.LEVEL_COLOURS[e.priority.value],
               tooltip=lambda e: e.priority_reason),
    ]  # fmt: skip
    if not compact:
        columns.append(Column("Explanation", lambda e: e.explanation, 320))
    return columns


def event_key(event: Event) -> int:
    return event.id


# -- date range -------------------------------------------------------------


class PeriodSelector(QWidget):
    """Preset or custom local date range, returned as UTC timestamps."""

    changed = Signal()
    PRESETS = (
        ("All time", None),
        ("Today", 0),
        ("Last 7 days", 6),
        ("Last 30 days", 29),
        ("Custom range", -1),
    )

    def __init__(self) -> None:
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.preset = QComboBox()
        for text, value in self.PRESETS:
            self.preset.addItem(text, value)
        row.addWidget(self.preset)
        today = QDate.currentDate()
        self.start = QDateEdit(today.addDays(-6))
        self.end = QDateEdit(today)
        self.to_label = label("to", "muted")
        for widget in (self.start, self.to_label, self.end):
            row.addWidget(widget)
        for editor in (self.start, self.end):
            editor.setCalendarPopup(True)
            editor.setDisplayFormat("yyyy-MM-dd")
            editor.dateChanged.connect(lambda _d: self.changed.emit())
        self.preset.currentIndexChanged.connect(self._preset_changed)
        self._preset_changed()

    def _preset_changed(self, *_args) -> None:
        custom = self.preset.currentData() == -1
        for widget in (self.start, self.to_label, self.end):
            widget.setVisible(custom)
        self.changed.emit()

    def bounds(self) -> tuple[str | None, str | None]:
        """(inclusive start, exclusive end) as stored UTC timestamps."""
        days = self.preset.currentData()
        if days is None:
            return None, None
        if days == -1:
            first, last = self.start.date().toPython(), self.end.date().toPython()
            return _local_midnight(first), _local_midnight(last + timedelta(days=1))
        today = datetime.now().date()
        return _local_midnight(today - timedelta(days=days)), None


def _local_midnight(day) -> str:
    local = datetime(day.year, day.month, day.day).astimezone()
    return to_timestamp(local.astimezone(timezone.utc))
