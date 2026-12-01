"""Sentinel entry point: ``python main.py``."""

from __future__ import annotations

import fcntl
import logging
import os
import signal
import sys

if sys.version_info < (3, 11):
    sys.exit("Sentinel requires Python 3.11 or newer.")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMessageBox

from app.config import DATABASE_NAME, data_dir
from app.database import Database, DatabaseError
from ui.main_window import MainWindow
from ui.styles import apply_theme


def acquire_instance_lock(directory) -> int | None:
    """Two copies sharing a database would record every change twice."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(directory / "sentinel.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def main() -> int:
    logging.basicConfig(
        level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    app = QApplication(sys.argv)
    app.setApplicationName("Sentinel")
    app.setApplicationDisplayName("Sentinel")
    apply_theme(app)

    def fail(message: str) -> int:
        print(f"Sentinel: {message}", file=sys.stderr)
        QMessageBox.critical(None, "Sentinel cannot start", message)
        return 1

    try:
        directory = data_dir()
        lock = acquire_instance_lock(directory)
        if lock is None:
            return fail("Sentinel is already running.")
        db = Database(directory / DATABASE_NAME)
    except (OSError, DatabaseError) as error:
        return fail(str(error))

    window = MainWindow(db)
    window.show()
    window.start()

    # Let Ctrl+C or `kill` close the app cleanly; the timer lets Python run.
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: window.close())
    heartbeat = QTimer()
    heartbeat.timeout.connect(lambda: None)
    heartbeat.start(250)
    app.aboutToQuit.connect(window.engine.stop)

    code = app.exec()
    window.engine.stop()
    if getattr(window, "stopped_cleanly", True):
        db.close()
    os.close(lock)
    return code


if __name__ == "__main__":
    sys.exit(main())
