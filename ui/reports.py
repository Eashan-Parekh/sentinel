"""Security Reports: summarise recorded events and export CSV or JSON."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QComboBox, QFileDialog, QHBoxLayout

from app.database import EventFilter
from app.explanations import NOT_A_VERDICT
from app.models import EventType, Folder
from app.reports import ExportError, export_report

from . import styles
from .activity import folder_combo
from .components import (
    Column,
    Page,
    PeriodSelector,
    StatStrip,
    Table,
    button,
    format_time,
    label,
    plural,
    visible_text,
)


class ReportsPage(Page):
    def __init__(self, engine, window) -> None:
        super().__init__(
            "Security Reports", "Summaries and exports of recorded integrity events"
        )
        self.engine = engine
        self.window_ = window
        self.csv_button = button("Export CSV…", lambda: self.choose_export("csv"))
        self.json_button = button(
            "Export JSON…", lambda: self.choose_export("json"), "primary"
        )
        self.header_actions.addWidget(self.csv_button)
        self.header_actions.addWidget(self.json_button)

        scope = QHBoxLayout()
        scope.addWidget(label("Report on", "muted"))
        self.folder = QComboBox()
        self.period = PeriodSelector()
        scope.addWidget(self.folder)
        scope.addWidget(self.period)
        scope.addStretch(1)
        self.body.addLayout(scope)

        self.body.addWidget(label("BY PRIORITY", "section"))
        self.priorities = StatStrip(["All events", "High", "Medium", "Low"])
        self.body.addWidget(self.priorities)
        self.body.addWidget(label("BY EVENT TYPE", "section"))
        self.types = StatStrip([kind.label for kind in EventType])
        self.body.addWidget(self.types)

        self.body.addWidget(label("FOLDERS INCLUDED", "section"))
        self.table = Table(
            [
                Column("Folder", lambda r: r[0].name, 150),
                Column("Path", lambda r: r[0].path, 260, elide_middle=True),
                Column(
                    "Baseline created",
                    lambda r: format_time(r[1].created_at, False) if r[1] else "—",
                    140,
                ),
                Column(
                    "Files",
                    lambda r: f"{r[1].file_count:,}" if r[1] else "—",
                    70,
                ),
                Column("Events", lambda r: f"{r[2]:,}", 70),
                Column(
                    "Status",
                    lambda r: "Removed" if r[0].removed_at else "Active",
                    80,
                ),
            ],
            key=lambda r: r[0].id,
            placeholder="No folders to report on.",
            stretch=1,
        )
        self.body.addWidget(self.table, 1)
        self.result = label("", "muted", wrap=True)
        self.body.addWidget(self.result)
        self.body.addWidget(
            label(
                "Reports contain file paths and hashes, not file contents. Review them "
                "before sharing. " + NOT_A_VERDICT,
                "muted",
                wrap=True,
            )
        )
        self.folder.currentIndexChanged.connect(lambda _i: self.refresh())
        self.period.changed.connect(self.refresh)

    def criteria(self) -> EventFilter:
        since, until = self.period.bounds()
        return EventFilter(
            folder_id=self.folder.currentData(), since=since, until=until
        )

    def refresh(self) -> None:
        db = self.engine.db
        folder_combo(db, self.folder)
        criteria = self.criteria()
        by_priority = db.event_breakdown("priority", criteria)
        by_type = db.event_breakdown("event_type", criteria)
        self.priorities.set_value(0, sum(by_priority.values()))
        for index, (key, colour) in enumerate(
            (("high", styles.RED), ("medium", styles.ORANGE), ("low", None)), 1
        ):
            self.priorities.set_value(index, by_priority.get(key, 0), colour)
        for index, kind in enumerate(EventType):
            self.types.set_value(index, by_type.get(kind.value, 0))

        rows: list[tuple[Folder, object, int]] = []
        for folder in db.list_folders(include_removed=True):
            if criteria.folder_id is not None and folder.id != criteria.folder_id:
                continue
            count = db.count_events(
                EventFilter(
                    folder_id=folder.id, since=criteria.since, until=criteria.until
                )
            )
            if folder.removed_at and not count:
                continue
            rows.append((folder, db.active_snapshot(folder.id), count))
        self.table.set_rows(rows)
        for widget in (self.csv_button, self.json_button):
            widget.setEnabled(bool(rows))

    def choose_export(self, file_format: str) -> None:
        suggested = Path.home() / "Documents" / f"sentinel-report.{file_format}"
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export {file_format.upper()} report",
            str(suggested),
            f"{file_format.upper()} (*.{file_format})",
        )
        if path:
            self.export(path, file_format)

    def export(self, path: str, file_format: str) -> None:
        try:
            saved = export_report(self.engine.db, path, file_format, self.criteria())
        except ExportError as error:
            self.window_.show_error("Report not saved", str(error))
            return
        count = self.engine.db.count_events(self.criteria())
        self.result.setText(
            visible_text(f"Saved {plural(count, 'event')} to {saved}")
        )
