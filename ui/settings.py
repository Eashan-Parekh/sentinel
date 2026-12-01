"""Settings: database location, preferences, monitoring behaviour and About."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QDoubleSpinBox,
    QFormLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.config import DATA_DIR_ENV, DEFAULT_IGNORE_PATTERNS, Settings
from app.explanations import NOT_A_VERDICT

from .components import Page, Panel, button, label


def _panel(title: str) -> Panel:
    panel = Panel(margins=16)
    panel.body.addWidget(label(title.upper(), "section"))
    return panel


def _hint(text: str):
    return label(text, "muted", wrap=True)


class SettingsPage(Page):
    def __init__(self, engine, window) -> None:
        super().__init__("Settings", "Storage, preferences and monitoring behaviour")
        self.engine = engine
        self.window_ = window
        self._dirty = False
        self.save_button = button("Save changes", self.save, "primary")
        self.revert_button = button("Revert", self.revert)
        self.header_actions.addWidget(self.revert_button)
        self.header_actions.addWidget(self.save_button)

        content = QWidget()
        content.setObjectName("scrollBody")
        column = QVBoxLayout(content)
        column.setContentsMargins(0, 0, 8, 0)
        column.setSpacing(12)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)
        scroll.viewport().setStyleSheet("background: transparent;")
        self.body.addWidget(scroll, 1)

        storage = _panel("Database location")
        row = QHBoxLayout()
        path = label(str(engine.db.path), wrap=True)
        path.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row.addWidget(path, 1)
        row.addWidget(
            button(
                "Open folder",
                lambda: QDesktopServices.openUrl(
                    QUrl.fromLocalFile(str(engine.db.path.parent))
                ),
            )
        )
        storage.body.addLayout(row)
        storage.body.addWidget(
            _hint(
                "Stored only on this Mac. It holds paths, hashes and event history, "
                f"never file contents. Set {DATA_DIR_ENV} before launching to use a "
                "different folder."
            )
        )
        column.addWidget(storage)

        monitoring = _panel("Monitoring behaviour")
        self.realtime = QCheckBox("Monitor folders in real time")
        self.startup = QCheckBox("Run an integrity scan of every folder at startup")
        self.reuse = QCheckBox("Faster scans: skip re-hashing files that look unchanged")
        for widget in (self.realtime, self.startup, self.reuse):
            monitoring.body.addWidget(widget)
        monitoring.body.addWidget(
            _hint(
                "Faster scans trust a file's size, timestamps and file ID. This is less "
                "thorough than hashing every file and can miss deliberate tampering."
            )
        )
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignLeft)
        form.setHorizontalSpacing(24)
        self.settle = QDoubleSpinBox()
        self.settle.setRange(*Settings.LIMITS["settle_seconds"])
        self.settle.setSingleStep(0.5)
        self.settle.setDecimals(1)
        self.settle.setSuffix(" seconds")
        self.max_files = QSpinBox()
        self.max_files.setRange(*Settings.LIMITS["max_files"])
        self.max_files.setSingleStep(1000)
        self.max_files.setGroupSeparatorShown(True)
        self.max_size = QDoubleSpinBox()
        self.max_size.setRange(*Settings.LIMITS["max_total_gb"])
        self.max_size.setDecimals(1)
        self.max_size.setSuffix(" GB")
        for title, widget in (
            ("Wait for quiet before checking a change", self.settle),
            ("Largest folder: number of files", self.max_files),
            ("Largest folder: total size", self.max_size),
        ):
            widget.setFixedWidth(170)
            form.addRow(title, widget)
        monitoring.body.addLayout(form)
        column.addWidget(monitoring)

        ignored = _panel("Ignored names")
        self.patterns = QPlainTextEdit()
        self.patterns.setObjectName("mono")
        self.patterns.setFixedHeight(150)
        ignored.body.addWidget(self.patterns)
        row = QHBoxLayout()
        row.addWidget(
            _hint(
                "One wildcard pattern per line, matched against file and folder names. "
                "Ignored items are never checked, so keep this list short. A folder "
                "uses the new list after you rebuild its baseline."
            ),
            1,
        )
        row.addWidget(button("Restore defaults", self._default_patterns))
        ignored.body.addLayout(row)
        column.addWidget(ignored)

        preferences = _panel("Application preferences")
        form = QFormLayout()
        form.setHorizontalSpacing(24)
        self.row_limit = QSpinBox()
        self.row_limit.setRange(*Settings.LIMITS["activity_row_limit"])
        self.row_limit.setSingleStep(500)
        self.row_limit.setGroupSeparatorShown(True)
        self.row_limit.setFixedWidth(170)
        form.addRow("Most events listed on the Activity page", self.row_limit)
        preferences.body.addLayout(form)
        column.addWidget(preferences)

        about = _panel("About Sentinel")
        about.body.addWidget(label(f"Sentinel {__version__}", "headline"))
        about.body.addWidget(
            label(
                "A local file integrity monitor. It makes no network connections and "
                "never modifies, deletes, quarantines or runs monitored files.",
                wrap=True,
            )
        )
        about.body.addWidget(
            _hint(f"Sentinel is not antivirus software. {NOT_A_VERDICT}")
        )
        about.body.addWidget(
            _hint("Monitoring runs only while Sentinel is open.")
        )
        column.addWidget(about)
        column.addStretch(1)

        for signal in (
            self.realtime.toggled,
            self.startup.toggled,
            self.reuse.toggled,
            self.settle.valueChanged,
            self.max_files.valueChanged,
            self.max_size.valueChanged,
            self.row_limit.valueChanged,
            self.patterns.textChanged,
        ):
            signal.connect(self._edited)
        self.revert()

    def _edited(self, *_args) -> None:
        self._set_dirty(self.form_values() != self.engine.settings)

    def _set_dirty(self, dirty: bool) -> None:
        self._dirty = dirty
        self.save_button.setEnabled(dirty)
        self.revert_button.setEnabled(dirty)

    def form_values(self) -> Settings:
        return replace(
            self.engine.settings,
            realtime_monitoring=self.realtime.isChecked(),
            scan_on_startup=self.startup.isChecked(),
            reuse_unchanged_hashes=self.reuse.isChecked(),
            settle_seconds=round(self.settle.value(), 1),
            max_files=self.max_files.value(),
            max_total_gb=round(self.max_size.value(), 1),
            activity_row_limit=self.row_limit.value(),
            ignore_patterns=tuple(
                line.strip()
                for line in self.patterns.toPlainText().splitlines()
                if line.strip()
            ),
        )

    def _default_patterns(self) -> None:
        self.patterns.setPlainText("\n".join(DEFAULT_IGNORE_PATTERNS))

    def revert(self) -> None:
        settings = self.engine.settings
        widgets = (
            self.realtime, self.startup, self.reuse, self.settle, self.max_files,
            self.max_size, self.row_limit, self.patterns,
        )  # fmt: skip
        for widget in widgets:
            widget.blockSignals(True)
        self.realtime.setChecked(settings.realtime_monitoring)
        self.startup.setChecked(settings.scan_on_startup)
        self.reuse.setChecked(settings.reuse_unchanged_hashes)
        self.settle.setValue(settings.settle_seconds)
        self.max_files.setValue(settings.max_files)
        self.max_size.setValue(settings.max_total_gb)
        self.row_limit.setValue(settings.activity_row_limit)
        self.patterns.setPlainText("\n".join(settings.ignore_patterns))
        for widget in widgets:
            widget.blockSignals(False)
        self._set_dirty(False)

    def save(self) -> None:
        self.engine.update_settings(self.form_values())
        self.revert()
        self.window_.show_message("Settings saved")

    def refresh(self) -> None:
        if not self._dirty:
            self.revert()
