"""Overview: current monitoring status and recent results, all from the database."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QSplitter, QVBoxLayout, QWidget

from app import engine as states
from app.database import EventFilter
from app.models import Level

from . import styles
from .components import (
    Column,
    Page,
    Panel,
    StatStrip,
    Table,
    button,
    event_columns,
    event_key,
    format_time,
    label,
    plural,
)

ROWS = 50

SCAN_KINDS = {
    "baseline": "Baseline",
    "scan": "Manual scan",
    "startup": "Startup scan",
    "catch-up": "Catch-up scan",
}


def _section(title: str, widget: QWidget) -> QWidget:
    container = QWidget()
    layout = QVBoxLayout(container)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(6)
    layout.addWidget(label(title.upper(), "section"))
    layout.addWidget(widget, 1)
    return container


class OverviewPage(Page):
    open_event = Signal(int)
    open_folders = Signal()

    def __init__(self, engine) -> None:
        super().__init__("Overview", "Integrity monitoring status for your folders")
        self.engine = engine
        self.header_actions.addWidget(
            button("Manage folders", self.open_folders.emit)
        )

        banner = Panel(margins=14)
        row = QHBoxLayout()
        row.setSpacing(12)
        self.status_dot = label("●")
        row.addWidget(self.status_dot, 0, Qt.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(3)
        self.headline = label("", "headline", wrap=True)
        self.detail = label("", "muted", wrap=True)
        text.addWidget(self.headline)
        text.addWidget(self.detail)
        row.addLayout(text, 1)
        banner.body.addLayout(row)
        self.body.addWidget(banner)

        self.stats = StatStrip(
            [
                "Monitored folders",
                "Changes recorded",
                "High priority",
                "Differ from baseline",
            ]
        )
        self.body.addWidget(self.stats)

        self.latest = Table(
            event_columns(),
            event_key,
            "No changes recorded yet. Add a folder and create a baseline to begin.",
        )
        self.high = Table(
            event_columns(compact=True),
            event_key,
            "No high-priority events recorded.",
            stretch=1,
        )
        self.checks = Table(
            [
                Column("Folder", lambda s: s.folder_name, 140),
                Column(
                    "Result",
                    self._result_text,
                    130,
                    colour=lambda s: styles.GREEN
                    if s.status == "completed" and not s.differences
                    else styles.ORANGE
                    if s.status != "cancelled"
                    else None,
                    tooltip=lambda s: f"{SCAN_KINDS.get(s.kind, s.kind)}: "
                    f"{self._result_text(s)}. {s.files_checked:,} files read. "
                    f"{s.message}",
                ),
                Column(
                    "Finished",
                    lambda s: format_time(s.finished_at, seconds=False),
                    100,
                ),
            ],
            placeholder="No integrity checks have run yet.",
            stretch=1,
        )
        for table in (self.latest, self.high):
            table.row_activated.connect(lambda event: self.open_event.emit(event.id))

        lower = QSplitter(Qt.Horizontal)
        lower.addWidget(_section("High-priority events", self.high))
        lower.addWidget(_section("Recent integrity checks", self.checks))
        lower.setSizes([500, 500])
        split = QSplitter(Qt.Vertical)
        split.addWidget(_section("Latest activity", self.latest))
        split.addWidget(lower)
        split.setSizes([300, 260])
        split.setChildrenCollapsible(False)
        lower.setChildrenCollapsible(False)
        self.body.addWidget(split, 1)

    @staticmethod
    def _result_text(scan) -> str:
        if scan.status == "cancelled":
            return "Cancelled"
        if scan.status == "failed":
            return "Failed"
        if scan.kind == "baseline":
            if scan.errors:
                return f"Saved, {scan.errors} unreadable"
            return f"Saved, {plural(scan.files_checked, 'file')}"
        parts = [
            plural(scan.differences, "difference") if scan.differences else "Matches"
        ]
        if scan.errors:
            parts.append(f"{scan.errors} unverified")
        return ", ".join(parts)

    def refresh(self) -> None:
        db = self.engine.db
        folders = db.list_folders()
        by_state: dict[str, int] = {}
        added = changed = missing = unverified = unchecked = 0
        for folder in folders:
            state = self.engine.monitoring_state(folder)
            by_state[state] = by_state.get(state, 0) + 1
            if db.active_snapshot(folder.id):
                found = db.differences(folder.id)
                added += found.added
                changed += found.changed
                missing += found.missing
                unverified += found.unverified
            else:
                unchecked += 1
        differing = added + changed + missing

        self.stats.set_value(0, len(folders))
        self.stats.set_value(1, db.count_events())
        self.stats.set_value(
            2, db.count_events(EventFilter(priority=Level.HIGH)), styles.RED
        )
        self.stats.set_value(3, differing, styles.ORANGE)
        self.latest.set_rows(db.query_events(limit=ROWS))
        self.high.set_rows(
            db.query_events(EventFilter(priority=Level.HIGH), limit=ROWS)
        )
        self.checks.set_rows(db.list_scans(limit=ROWS))

        monitoring = by_state.get(states.MONITORING, 0)
        unavailable = by_state.get(states.UNAVAILABLE, 0)
        if not folders:
            colour, headline = styles.MUTED, "Nothing is being monitored"
            detail = "Add a folder on the Monitored Folders page, then create a baseline."
        else:
            if unavailable:
                colour = styles.RED
                headline = f"{plural(unavailable, 'folder')} unavailable"
            elif differing:
                colour = styles.ORANGE
                verb = "differs" if differing == 1 else "differ"
                headline = f"{plural(differing, 'file')} {verb} from the trusted baseline"
            elif unverified:
                colour = styles.ORANGE
                headline = f"{plural(unverified, 'item')} could not be verified"
            elif unchecked == len(folders):
                colour, headline = styles.MUTED, "Waiting for a baseline"
            elif unchecked or monitoring < len(folders):
                colour = styles.ORANGE
                headline = "Some folders are not being monitored"
            else:
                colour = styles.GREEN
                headline = "All monitored files match their baselines"
            parts = [
                f"Real-time monitoring active for {monitoring} of "
                f"{plural(len(folders), 'folder')}."
            ]
            if differing:
                parts.append(f"{changed} changed, {added} new, {missing} missing.")
            if unverified:
                parts.append(f"{unverified} unverified.")
            if unchecked:
                parts.append(f"{plural(unchecked, 'folder')} without a baseline.")
            if by_state.get(states.OFF):
                parts.append("Real-time monitoring is turned off in Settings.")
            parts.append("Results reflect each file as Sentinel last checked it.")
            detail = " ".join(parts)
        self.status_dot.setStyleSheet(f"color: {colour}; font-size: 18px;")
        self.headline.setText(headline)
        self.detail.setText(detail)
