"""Main window: navigation, status bar and the bridge to the background engine."""

from __future__ import annotations

from concurrent.futures import Future
from typing import Callable

from PySide6.QtCore import QObject, QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.database import Database
from app.engine import Engine, TaskProgress
from app.integrity import Cancelled
from app.scanner import FolderRemoved

from . import styles
from .activity import ActivityPage
from .components import button, icon_pixmap, label, nav_icon, plural, visible_text
from .folders import FoldersPage
from .overview import OverviewPage
from .reports import ReportsPage
from .settings import SettingsPage


class Bridge(QObject):
    """Carries notifications from worker threads to the interface thread."""

    notified = Signal(str, object)
    task_done = Signal(object, str, object)  # future, error title, success callback


class MainWindow(QMainWindow):
    def __init__(self, db: Database) -> None:
        super().__init__()
        self.setWindowTitle("Sentinel")
        self.resize(1180, 760)
        self.setMinimumSize(980, 640)

        self.bridge = Bridge()
        self.bridge.notified.connect(self._on_notification, Qt.QueuedConnection)
        self.bridge.task_done.connect(self._on_task_done, Qt.QueuedConnection)
        self.engine = Engine(db, self.bridge.notified.emit)

        self.overview = OverviewPage(self.engine)
        self.folders = FoldersPage(self.engine, self)
        self.activity = ActivityPage(self.engine)
        self.reports = ReportsPage(self.engine, self)
        self.settings = SettingsPage(self.engine, self)

        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        middle = QHBoxLayout()
        middle.setSpacing(0)
        self.pages = QStackedWidget()
        middle.addWidget(self._build_sidebar())
        middle.addWidget(self.pages, 1)
        outer.addLayout(middle, 1)
        outer.addWidget(self._build_status_bar())
        self.setCentralWidget(central)

        self.overview.open_event.connect(self.show_event)
        self.overview.open_folders.connect(lambda: self.show_page(1))

        # Bursts of notifications cause one refresh.
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(250)
        self._refresh_timer.timeout.connect(self.refresh)
        # Keeps "Today" labels and monitoring states current.
        self._clock_timer = QTimer(self)
        self._clock_timer.setInterval(30_000)
        self._clock_timer.timeout.connect(self.refresh)
        self._clock_timer.start()

        self.show_page(0)

    def _build_sidebar(self) -> QWidget:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(208)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(10, 16, 10, 12)
        layout.setSpacing(2)
        brand = QHBoxLayout()
        brand.setContentsMargins(8, 0, 0, 14)
        mark = label()
        mark.setPixmap(icon_pixmap("shield", styles.ACCENT, 22))
        brand.addWidget(mark)
        brand.addWidget(label("SENTINEL", "brand"), 1)
        layout.addLayout(brand)

        self.navigation = QButtonGroup(self)
        self.navigation.setExclusive(True)
        entries = (
            ("overview", "Overview", self.overview),
            ("folders", "Monitored Folders", self.folders),
            ("activity", "Activity", self.activity),
            ("reports", "Security Reports", self.reports),
            ("settings", "Settings", self.settings),
        )
        for index, (icon, title, page) in enumerate(entries):
            item = button(title, name="nav")
            item.setCheckable(True)
            item.setIcon(nav_icon(icon))
            item.setIconSize(QSize(18, 18))
            item.setShortcut(f"Ctrl+{index + 1}")  # Command on macOS
            item.clicked.connect(lambda _c=False, i=index: self.show_page(i))
            self.navigation.addButton(item, index)
            layout.addWidget(item)
            self.pages.addWidget(page)
        layout.addStretch(1)
        footer = label(f"Version {__version__}\nLocal only · No network", "muted")
        footer.setContentsMargins(10, 0, 0, 0)
        layout.addWidget(footer)
        return sidebar

    def _build_status_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("statusBar")
        bar.setFixedHeight(40)
        row = QHBoxLayout(bar)
        row.setContentsMargins(14, 4, 10, 4)
        row.setSpacing(12)
        self.status_text = label("Ready", "muted")
        self.status_text.setMinimumWidth(0)
        row.addWidget(self.status_text, 1)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setFixedWidth(180)
        row.addWidget(self.progress)
        self.cancel_button = button("Cancel", self.engine.cancel_current)
        row.addWidget(self.cancel_button)
        self.progress.hide()
        self.cancel_button.hide()
        return bar

    # -- navigation and refresh --------------------------------------------

    def start(self) -> None:
        self.engine.start()

    def show_page(self, index: int) -> None:
        self.navigation.button(index).setChecked(True)
        self.pages.setCurrentIndex(index)
        self.refresh()

    def show_event(self, event_id: int) -> None:
        self.show_page(2)
        self.activity.show_event(event_id)

    def refresh(self) -> None:
        self.pages.currentWidget().refresh()

    # -- messages -----------------------------------------------------------

    def show_message(self, text: str) -> None:
        self.status_text.setText(visible_text(text))

    def confirm(
        self, title: str, text: str, accept: str, warning: bool = False
    ) -> bool:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning if warning else QMessageBox.Question)
        box.setTextFormat(Qt.PlainText)
        box.setText(title)
        box.setInformativeText(text)
        yes = box.addButton(accept, QMessageBox.AcceptRole)
        cancel = box.addButton(QMessageBox.Cancel)
        box.setDefaultButton(cancel if warning else yes)
        box.setEscapeButton(cancel)
        box.exec()
        return box.clickedButton() is yes

    def show_error(self, title: str, text: str) -> None:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning)
        box.setTextFormat(Qt.PlainText)
        box.setText(title)
        box.setInformativeText(visible_text(text))
        box.exec()

    # -- background work ----------------------------------------------------

    def watch_task(
        self, future: Future, error_title: str, on_success: Callable | None = None
    ) -> None:
        """Run ``on_success`` or show the error, on the interface thread."""
        if self.engine.busy:
            self.cancel_button.show()
        future.add_done_callback(
            lambda f: self.bridge.task_done.emit(f, error_title, on_success)
        )

    def _on_task_done(
        self, future: Future, error_title: str, on_success: Callable | None
    ) -> None:
        if future.cancelled():
            return
        error = future.exception()
        if error is None:
            self.refresh()
            if on_success:
                on_success(future.result())
        elif isinstance(error, (Cancelled, FolderRemoved)):
            self.show_message("Cancelled. Nothing was replaced.")
        else:
            self.show_error(error_title, str(error))

    def _on_notification(self, kind: str, payload: object) -> None:
        if kind == "progress":
            self._show_progress(payload)
        elif kind == "idle":
            if not self.engine.busy:
                self.progress.hide()
                self.cancel_button.hide()
                if self.status_text.text().endswith("…"):
                    self.status_text.setText("Ready")
                self._refresh_timer.start()
        elif kind == "events":
            if len(payload) == 1:
                event = payload[0]
                self.show_message(
                    f"{event.event_type.label}: {event.rel_path} "
                    f"({event.priority.label.lower()} priority)"
                )
            else:
                self.show_message(f"{plural(len(payload), 'new event')} recorded")
            self._refresh_timer.start()
        elif kind == "changed":
            self._refresh_timer.start()
        elif kind == "error":
            self.show_message(str(payload))

    def _show_progress(self, progress: TaskProgress) -> None:
        if not self.engine.busy:
            return  # A late notice from a task that already finished.
        self.progress.show()
        self.cancel_button.show()
        self.progress.setRange(0, progress.total)  # 0..0 shows a busy indicator
        self.progress.setValue(progress.done)
        text = progress.label
        if progress.total:
            text += f" — {progress.done:,} of {progress.total:,}: {progress.current}"
        else:
            text += "…"
        metrics = self.status_text.fontMetrics()
        self.status_text.setText(
            metrics.elidedText(
                visible_text(text), Qt.ElideMiddle, max(self.width() - 520, 300)
            )
        )

    def closeEvent(self, event) -> None:
        self._clock_timer.stop()
        self._refresh_timer.stop()
        self.stopped_cleanly = self.engine.stop()
        super().closeEvent(event)
