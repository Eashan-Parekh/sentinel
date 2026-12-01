"""Activity: searchable, filterable event history with a detail view."""

from __future__ import annotations

import os
import subprocess
from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLineEdit,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from app.database import EventFilter
from app.explanations import NOT_A_VERDICT
from app.models import Event, EventType, Level

from . import styles
from .components import (
    Page,
    Panel,
    PeriodSelector,
    Table,
    button,
    event_columns,
    event_key,
    format_bytes,
    format_full_time,
    label,
    plural,
    visible_text,
)

SOURCES = {
    "realtime": "Real-time monitoring",
    "scan": "Manual integrity scan",
    "startup": "Scan at startup",
    "catch-up": "Catch-up scan",
}


def folder_combo(db, combo: QComboBox) -> None:
    """Fill with all folders that are monitored or still have history."""
    selected = combo.currentData()
    combo.blockSignals(True)
    combo.clear()
    combo.addItem("All folders", None)
    for folder in db.list_folders(include_removed=True):
        if folder.removed_at and not db.count_events(EventFilter(folder_id=folder.id)):
            continue
        suffix = " (removed)" if folder.removed_at else ""
        combo.addItem(visible_text(folder.name) + suffix, folder.id)
        combo.setItemData(combo.count() - 1, folder.path, Qt.UserRole + 1)
    combo.setCurrentIndex(max(combo.findData(selected), 0))
    combo.blockSignals(False)


class DetailPanel(Panel):
    def __init__(self) -> None:
        super().__init__(margins=0, spacing=0)
        self.current: Event | None = None
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        content = QWidget()
        content.setObjectName("scrollBody")
        scroll.viewport().setStyleSheet("background: transparent;")
        scroll.setStyleSheet("background: transparent;")
        self.content = QVBoxLayout(content)
        self.content.setContentsMargins(14, 14, 14, 14)
        self.content.setSpacing(4)
        scroll.setWidget(content)
        self.body.addWidget(scroll, 1)

        self.empty = label("Select an event to see its details.", "muted", wrap=True)
        self.content.addWidget(self.empty)
        self.title = self._value("headline")
        self.badge = self._value()
        self.sections: list[QWidget] = []
        self.values: dict[str, object] = {}
        for key, heading, style in (
            ("what", "What happened", ""),
            ("why", "Why it matters", ""),
            ("next", "What to investigate", ""),
            ("priority", "Why this priority", ""),
            ("path", "Full path", ""),
            ("previous", "Previous path", ""),
            ("facts", "Details", ""),
            ("hashes", "SHA-256", "mono"),
        ):
            head = label(heading.upper(), "section")
            head.setContentsMargins(0, 10, 0, 0)
            self.content.addWidget(head)
            self.values[key] = (head, self._value(style))
        self.disclaimer = self._value("muted")
        self.disclaimer.setContentsMargins(0, 14, 0, 0)
        self.content.addStretch(1)

        actions = QHBoxLayout()
        actions.setContentsMargins(14, 8, 14, 12)
        self.reveal = button("Show in Finder", self._reveal)
        self.copy = button("Copy path", self._copy)
        actions.addWidget(self.reveal)
        actions.addWidget(self.copy)
        actions.addStretch(1)
        self.body.addLayout(actions)
        self.show_event(None)

    def _value(self, style: str = ""):
        widget = label("", style, wrap=True)
        widget.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.content.addWidget(widget)
        return widget

    def _set(self, key: str, text: str) -> None:
        head, value = self.values[key]
        head.setVisible(bool(text))
        value.setVisible(bool(text))
        value.setText(text)

    def show_event(self, event: Event | None) -> None:
        self.current = event
        present = event is not None
        self.empty.setVisible(not present)
        for widget in (self.title, self.badge, self.disclaimer, self.reveal, self.copy):
            widget.setVisible(present)
        if not present:
            for key in self.values:
                self._set(key, "")
            return
        self.title.setText(_breakable(f"{event.event_type.label}: {event.filename}"))
        self.badge.setText(f"● {event.priority.label} priority · {event.assessment}")
        self.badge.setStyleSheet(
            f"color: {styles.LEVEL_COLOURS[event.priority.value]};"
        )
        self._set("what", visible_text(event.explanation))
        self._set("why", event.why_it_matters)
        self._set("next", event.next_steps)
        self._set("priority", visible_text(event.priority_reason))
        self._set("path", _breakable(self._full_path(event, event.rel_path)))
        self._set(
            "previous",
            _breakable(self._full_path(event, event.old_rel_path))
            if event.old_rel_path
            else "",
        )
        facts = [
            f"Detected: {format_full_time(event.detected_at)}",
            f"Detected by: {SOURCES.get(event.source, event.source)}",
            f"File type: {event.category.value}",
            f"Folder: {visible_text(event.folder_name)} "
            f"({event.folder_importance.label.lower()} importance)",
        ]
        if event.size_before is not None:
            facts.append(f"Size before: {format_bytes(event.size_before)}")
        if event.size_after is not None:
            facts.append(f"Size now: {format_bytes(event.size_after)}")
        if event.file_mtime_ns is not None:
            facts.append(f"File modified time: {_mtime(event.file_mtime_ns)}")
        if event.error:
            facts.append(f"Error: {event.error}")
        self._set("facts", "\n".join(facts))
        hashes = [
            f"{title}\n{_split_hash(value)}"
            for title, value in (
                ("Baseline", event.baseline_sha256),
                ("Previously observed", event.previous_sha256),
                ("Observed", event.current_sha256),
            )
            if value
        ]
        self._set("hashes", "\n\n".join(hashes))
        self.disclaimer.setText(NOT_A_VERDICT)
        self.reveal.setEnabled(os.path.lexists(self._full_path_raw(event)))

    @staticmethod
    def _full_path_raw(event: Event) -> str:
        return os.path.normpath(os.path.join(event.folder_path, event.rel_path))

    @staticmethod
    def _full_path(event: Event, rel_path: str) -> str:
        return visible_text(os.path.normpath(os.path.join(event.folder_path, rel_path)))

    def _reveal(self) -> None:
        # "open -R" only selects the item in Finder; it never opens or runs it.
        if self.current:
            path = self._full_path_raw(self.current)
            if os.path.lexists(path):
                subprocess.Popen(["/usr/bin/open", "-R", path])

    def _copy(self) -> None:
        if self.current:
            QApplication.clipboard().setText(self._full_path_raw(self.current))


def _breakable(text: str) -> str:
    """Let long paths wrap inside a narrow panel."""
    return visible_text(text) if len(text) < 30 else "/​".join(
        visible_text(part) for part in text.split("/")
    )


def _split_hash(value: str) -> str:
    return f"{value[:32]}\n{value[32:]}"


def _mtime(nanoseconds: int) -> str:
    try:
        moment = datetime.fromtimestamp(nanoseconds / 1e9).astimezone()
    except (OverflowError, OSError, ValueError):
        return "unreadable"
    return moment.strftime("%Y-%m-%d %H:%M:%S %Z")


class ActivityPage(Page):
    def __init__(self, engine) -> None:
        super().__init__("Activity", "Every recorded change, newest first")
        self.engine = engine
        self._pinned = False

        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search file name or path")
        self.search.setClearButtonEnabled(True)
        self.folder = QComboBox()
        self.type = QComboBox()
        self.type.addItem("All events", None)
        for kind in EventType:
            self.type.addItem(kind.label, kind.value)
        self.priority = QComboBox()
        self.priority.addItem("All priorities", None)
        for level in Level:
            self.priority.addItem(f"{level.label} priority", level.value)
        self.period = PeriodSelector()
        filters.addWidget(self.search, 1)
        for widget in (self.folder, self.type, self.priority, self.period):
            filters.addWidget(widget)
        self.body.addLayout(filters)

        status = QHBoxLayout()
        self.count = label("", "muted")
        status.addWidget(self.count, 1)
        self.reset_button = button("Clear filters", self.clear_filters)
        status.addWidget(self.reset_button)
        self.body.addLayout(status)

        self.table = Table(event_columns(), event_key, "No events match these filters.")
        self.detail = DetailPanel()
        self.detail.setMinimumWidth(300)
        self.table.selection_changed.connect(self._selected)
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setStretchFactor(0, 1)
        split.setSizes([620, 340])
        split.setChildrenCollapsible(False)
        self.body.addWidget(split, 1)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(200)
        self._debounce.timeout.connect(self.refresh)
        self.search.textChanged.connect(lambda _t: self._debounce.start())
        for combo in (self.folder, self.type, self.priority):
            combo.currentIndexChanged.connect(lambda _i: self.refresh())
        self.period.changed.connect(self.refresh)

    def _selected(self, event: Event | None) -> None:
        if event is None and self._pinned:
            return  # Keep showing an event that is older than the listed rows.
        if event is not None:
            self._pinned = False
        if event is None or self.detail.current != event:
            self.detail.show_event(event)

    def criteria(self) -> EventFilter:
        since, until = self.period.bounds()
        kind = self.type.currentData()
        level = self.priority.currentData()
        return EventFilter(
            folder_id=self.folder.currentData(),
            priority=Level(level) if level else None,
            event_type=EventType(kind) if kind else None,
            since=since,
            until=until,
            search=self.search.text(),
        )

    def refresh(self) -> None:
        folder_combo(self.engine.db, self.folder)
        criteria = self.criteria()
        limit = self.engine.settings.activity_row_limit
        events = self.engine.db.query_events(criteria, limit=limit)
        total = self.engine.db.count_events(criteria)
        self.table.set_rows(events)
        text = plural(total, "event")
        if total > len(events):
            text = (
                f"Showing the newest {len(events):,} of {total:,} events. Narrow the "
                "filters or export a report to see the rest."
            )
        self.count.setText(text)
        self.reset_button.setEnabled(criteria != EventFilter())

    def clear_filters(self) -> None:
        widgets = (self.search, self.folder, self.type, self.priority, self.period.preset)
        for widget in widgets:
            widget.blockSignals(True)
        self.search.clear()
        for combo in widgets[1:]:
            combo.setCurrentIndex(0)
        for widget in widgets:
            widget.blockSignals(False)
        self.period._preset_changed()

    def show_event(self, event_id: int) -> None:
        self._pinned = False
        self.clear_filters()
        if not self.table.select_key(event_id):
            # Older than the rows shown: display its details directly.
            self.table.clearSelection()
            self._pinned = True
            self.detail.show_event(self.engine.db.get_event(event_id))
