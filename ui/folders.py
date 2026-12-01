"""Monitored Folders: add, remove, baseline, scan, pause and set importance."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QVBoxLayout,
)

from app import engine as states
from app.models import Differences, Folder, Level, ScanRecord, Snapshot

from . import styles
from .components import (
    Column,
    Page,
    Panel,
    Table,
    button,
    format_bytes,
    format_full_time,
    format_time,
    label,
    plural,
    visible_text,
)

STATE_TEXT = {
    states.MONITORING: ("● Monitoring", styles.GREEN),
    states.PAUSED: ("Paused", styles.MUTED),
    states.OFF: ("Real-time off", styles.MUTED),
    states.UNAVAILABLE: ("● Unavailable", styles.RED),
    states.NO_BASELINE: ("Needs baseline", styles.ORANGE),
    states.STARTING: ("Starting…", styles.MUTED),
}

IMPORTANCE_HELP = (
    "Importance sets the minimum priority of events in this folder. Executables and "
    "key configuration files are rated High regardless."
)


@dataclass
class FolderRow:
    folder: Folder
    state: str
    snapshot: Snapshot | None
    differences: Differences
    last_check: ScanRecord | None

    @property
    def id(self) -> int:
        return self.folder.id

    @property
    def baseline_text(self) -> str:
        if self.snapshot is None:
            return "Not created"
        parts = []
        if self.differences.total:
            parts.append(plural(self.differences.total, "difference"))
        if self.differences.unverified:
            parts.append(f"{self.differences.unverified} unverified")
        return ", ".join(parts) if parts else "Matches"

    @property
    def baseline_colour(self) -> str:
        if self.snapshot is None or self.baseline_text != "Matches":
            return styles.ORANGE
        return styles.GREEN


def importance_combo(selected: Level = Level.MEDIUM) -> QComboBox:
    combo = QComboBox()
    for level in Level:
        combo.addItem(level.label, level.value)
    combo.setCurrentIndex(combo.findData(selected.value))
    return combo


class AddFolderDialog(QDialog):
    def __init__(self, path: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add folder")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 14)
        layout.setSpacing(10)
        layout.addWidget(label("FOLDER", "section"))
        layout.addWidget(label(visible_text(path), wrap=True))
        layout.addWidget(label("IMPORTANCE", "section"))
        self.importance = importance_combo()
        layout.addWidget(self.importance)
        layout.addWidget(label(IMPORTANCE_HELP, "muted", wrap=True))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Add folder")
        buttons.button(QDialogButtonBox.Ok).setObjectName("primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def level(self) -> Level:
        return Level(self.importance.currentData())


class FoldersPage(Page):
    def __init__(self, engine, window) -> None:
        super().__init__(
            "Monitored Folders",
            "Folders Sentinel compares against a trusted SHA-256 baseline",
        )
        self.engine = engine
        self.window_ = window
        self.header_actions.addWidget(
            button("Add folder…", self.choose_folder, "primary")
        )

        actions = QHBoxLayout()
        self.baseline_button = button("Create baseline", self.create_baseline)
        self.scan_button = button("Run integrity scan", self.run_scan)
        self.pause_button = button("Pause", self.toggle_enabled)
        self.remove_button = button("Remove…", self.remove_folder, "danger")
        for widget in (self.baseline_button, self.scan_button, self.pause_button):
            actions.addWidget(widget)
        actions.addStretch(1)
        actions.addWidget(self.remove_button)
        self.body.addLayout(actions)

        self.table = Table(
            [
                Column("Folder", lambda r: r.folder.name, 150),
                Column("Path", lambda r: r.folder.path, 240, elide_middle=True),
                Column(
                    "Importance",
                    lambda r: r.folder.importance.label,
                    104,
                    colour=lambda r: styles.LEVEL_COLOURS[r.folder.importance.value],
                ),
                Column(
                    "Monitoring",
                    lambda r: STATE_TEXT[r.state][0],
                    115,
                    colour=lambda r: STATE_TEXT[r.state][1],
                ),
                Column(
                    "Baseline",
                    lambda r: r.baseline_text,
                    125,
                    colour=lambda r: r.baseline_colour,
                ),
                Column(
                    "Last scan",
                    lambda r: format_time(r.last_check.finished_at, seconds=False)
                    if r.last_check
                    else "Never",
                    105,
                ),
            ],
            placeholder="No folders yet. Choose “Add folder…” to start monitoring.",
            stretch=1,
        )
        self.table.selection_changed.connect(self._show_details)
        self.body.addWidget(self.table, 1)

        details = Panel()
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(6)
        self.fields = {}
        for row, (key, title) in enumerate(
            (
                ("path", "Full path"),
                ("baseline", "Baseline"),
                ("compare", "Compared with baseline"),
                ("check", "Last integrity scan"),
            )
        ):
            grid.addWidget(label(title, "muted"), row, 0)
            value = label("—", wrap=True)
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.fields[key] = value
            grid.addWidget(value, row, 1)
        grid.addWidget(label("Importance", "muted"), 4, 0)
        importance_row = QHBoxLayout()
        importance_row.setSpacing(12)
        self.importance = importance_combo()
        self.importance.activated.connect(self._importance_changed)
        importance_row.addWidget(self.importance)
        importance_row.addWidget(label(IMPORTANCE_HELP, "muted", wrap=True), 1)
        grid.addLayout(importance_row, 4, 1)
        grid.setColumnStretch(1, 1)
        details.body.addLayout(grid)
        self.body.addWidget(details)
        self._show_details(None)

    # -- data ---------------------------------------------------------------

    def refresh(self) -> None:
        db = self.engine.db
        rows = []
        for folder in db.list_folders():
            checks = [
                s
                for s in db.list_scans(limit=20, folder_id=folder.id)
                if s.kind != "baseline" and s.status != "cancelled"
            ]
            rows.append(
                FolderRow(
                    folder,
                    self.engine.monitoring_state(folder),
                    db.active_snapshot(folder.id),
                    db.differences(folder.id),
                    checks[0] if checks else None,
                )
            )
        had_selection = self.table.selected_row() is not None
        self.table.set_rows(rows)
        if rows and not had_selection:
            self.table.selectRow(0)

    def _show_details(self, row: FolderRow | None) -> None:
        has = row is not None
        for widget in (self.pause_button, self.remove_button, self.importance):
            widget.setEnabled(has)
        self.baseline_button.setEnabled(has)
        self.scan_button.setEnabled(bool(has and row.snapshot))
        self.scan_button.setToolTip(
            "" if not has or row.snapshot else "Create a baseline first."
        )
        if not has:
            for value in self.fields.values():
                value.setText("—")
            return
        self.baseline_button.setText(
            "Rebuild baseline…" if row.snapshot else "Create baseline…"
        )
        self.pause_button.setText("Pause" if row.folder.enabled else "Resume")
        self.importance.setCurrentIndex(
            self.importance.findData(row.folder.importance.value)
        )
        self.fields["path"].setText(visible_text(row.folder.path))
        snapshot = row.snapshot
        if snapshot:
            text = (
                f"Created {format_full_time(snapshot.created_at)} · "
                f"{plural(snapshot.file_count, 'file')} · "
                f"{format_bytes(snapshot.total_bytes)}"
            )
            if snapshot.error_count:
                text += f" · {snapshot.error_count} could not be read"
            found = row.differences
            compare = (
                f"{found.changed} changed, {found.added} new, {found.missing} missing, "
                f"{found.unverified} unverified (as of the latest check)"
            )
        else:
            text = "Not created. Changes cannot be detected until a baseline exists."
            compare = "—"
        self.fields["baseline"].setText(text)
        self.fields["compare"].setText(compare)
        check = row.last_check
        if check:
            summary = (
                f"{format_full_time(check.finished_at)} · {check.status} · "
                f"{plural(check.files_checked, 'file')} read · "
                f"{plural(check.events_recorded, 'new event')}"
            )
            if check.message:
                summary += f" · {check.message}"
        else:
            summary = "Never"
        self.fields["check"].setText(visible_text(summary))

    # -- actions ------------------------------------------------------------

    def choose_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose a folder to monitor")
        if not path:
            return
        dialog = AddFolderDialog(path, self)
        if dialog.exec() == QDialog.Accepted:
            self.add_folder(path, dialog.level())

    def add_folder(self, path: str, importance: Level) -> None:
        def added(folder: Folder) -> None:
            self.refresh()
            self.table.select_key(folder.id)
            self.create_baseline()

        self.window_.watch_task(
            self.engine.add_folder(path, importance), "Folder not added", added
        )

    def create_baseline(self) -> None:
        row = self.table.selected_row()
        if row is None:
            return
        name = visible_text(row.folder.name)
        if row.snapshot:
            found = row.differences
            confirmed = self.window_.confirm(
                "Replace the trusted baseline?",
                f"The new snapshot of “{name}” will become the reference for all "
                "future integrity checks.\n\n"
                f"Current differences ({found.changed} changed, {found.added} new, "
                f"{found.missing} missing) will be accepted as trusted. Continue only "
                "if the folder is in a state you know is good.\n\n"
                f"The baseline from {format_full_time(row.snapshot.created_at)} will "
                "no longer be used. Event history is kept.",
                "Replace baseline",
                warning=True,
            )
        else:
            confirmed = self.window_.confirm(
                "Create a trusted baseline?",
                f"Sentinel will record a SHA-256 hash of every file in “{name}”. This "
                "snapshot becomes the reference for future integrity checks, so create "
                "it when you trust the folder's current contents.",
                "Create baseline",
            )
        if confirmed:
            self.window_.watch_task(
                self.engine.create_baseline(row.id, replace_existing=bool(row.snapshot)),
                "Baseline not saved",
                lambda s: self.window_.show_message(
                    f"Baseline saved for {name}: {plural(s.file_count, 'file')}"
                    + (f", {s.error_count} unreadable" if s.error_count else "")
                ),
            )

    def run_scan(self) -> None:
        row = self.table.selected_row()
        if row is None or row.snapshot is None:
            return

        def done(result) -> None:
            name = visible_text(row.folder.name)
            if result.status == "failed":
                text = f"Scan of {name} failed. {result.message}"
            else:
                text = (
                    f"Scan of {name}: {plural(result.files_checked, 'file')} read, "
                    f"{plural(result.differences, 'difference')} from baseline, "
                    f"{plural(len(result.events), 'new event')}"
                )
                if result.unverified:
                    text += f", {result.unverified} unverified"
            self.window_.show_message(text)

        self.window_.watch_task(self.engine.scan(row.id), "Scan not completed", done)

    def toggle_enabled(self) -> None:
        row = self.table.selected_row()
        if row:
            self.engine.set_enabled(row.id, not row.folder.enabled)

    def remove_folder(self) -> None:
        row = self.table.selected_row()
        if row is None:
            return
        if self.window_.confirm(
            "Stop monitoring this folder?",
            f"{visible_text(row.folder.path)}\n\nYour files are not touched. Sentinel "
            "discards its baseline for this folder and keeps the event history.",
            "Remove folder",
            warning=True,
        ):
            self.engine.remove_folder(row.id)

    def _importance_changed(self, _index: int) -> None:
        row = self.table.selected_row()
        if row:
            level = Level(self.importance.currentData())
            if level is not row.folder.importance:
                self.engine.set_importance(row.id, level)
