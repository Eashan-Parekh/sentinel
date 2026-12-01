"""Background worker that owns monitoring and every long-running operation.

All hashing and all change recording happen on one thread, one task at a time, so
a scan can never race a real-time check. The interface submits tasks and receives
notifications through ``listener``; this module knows nothing about Qt.
"""

from __future__ import annotations

import logging
import os
import queue
import threading
import time
from concurrent.futures import Future
from dataclasses import dataclass
from typing import Callable

from . import folders as folder_rules
from . import scanner
from .config import Settings
from .database import Database
from .integrity import Cancelled
from .models import Folder, Level, Observation, to_timestamp, utc_now
from .monitoring import Batch, ChangeQueue, FolderWatcher

log = logging.getLogger(__name__)

HEALTH_INTERVAL = 3.0
PROGRESS_INTERVAL = 0.1
MAX_UNSTABLE_ROUNDS = 5

# Monitoring states shown for a folder.
MONITORING = "monitoring"
PAUSED = "paused"
OFF = "off"  # real-time monitoring disabled in settings
UNAVAILABLE = "unavailable"
NO_BASELINE = "no_baseline"
STARTING = "starting"


@dataclass(frozen=True)
class TaskProgress:
    label: str
    done: int = 0
    total: int = 0
    current: str = ""


Listener = Callable[[str, object], None]


@dataclass
class _Task:
    label: str
    folder_id: int | None
    run: Callable[[threading.Event], object]
    future: Future


class Engine:
    def __init__(
        self,
        db: Database,
        listener: Listener | None = None,
        *,
        watcher: FolderWatcher | None = None,
        clock=utc_now,
    ) -> None:
        self.db = db
        self.clock = clock
        self.settings: Settings = db.load_settings()
        self._listener = listener or (lambda kind, payload: None)
        self.changes = watcher.queue if watcher else ChangeQueue()
        self._watcher = watcher or FolderWatcher(self.changes)
        self._tasks: queue.Queue[_Task] = queue.Queue()
        self._stop = threading.Event()
        self._resync = threading.Event()
        self._lock = threading.RLock()
        self._current: tuple[int | None, threading.Event] | None = None
        self._pending = 0
        self._unavailable: dict[int, str] = {}
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        if self._thread:
            return
        if self.settings.scan_on_startup:
            for folder in self.db.list_folders():
                if folder.enabled and self.db.active_snapshot(folder.id):
                    self.scan(folder.id, source="startup")
        self._resync.set()
        self._thread = threading.Thread(
            target=self._work, name="sentinel-engine", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> bool:
        """Cancel work and stop watching. Returns False if the worker is stuck."""
        self._stop.set()
        with self._lock:
            if self._current:
                self._current[1].set()
        stopped = True
        if self._thread:
            self._thread.join(timeout)
            stopped = not self._thread.is_alive()
            self._thread = None
        while True:
            try:
                self._tasks.get_nowait().future.cancel()
            except queue.Empty:
                break
        self._watcher.stop()
        return stopped

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._pending > 0

    # -- requests from the interface ---------------------------------------

    def _submit(self, label: str, folder_id: int | None, run) -> Future:
        future: Future = Future()
        with self._lock:
            self._pending += 1
        future.add_done_callback(self._task_finished)
        self._tasks.put(_Task(label, folder_id, run, future))
        return future

    def _task_finished(self, _future: Future) -> None:
        with self._lock:
            self._pending -= 1
            idle = self._pending == 0
        if idle:
            self._notify("idle", None)

    def add_folder(self, path: str, importance: Level) -> Future:
        def run(cancel):
            folder = folder_rules.add_folder(
                self.db, path, importance, self.settings,
                cancel=cancel, clock=self.clock,
            )  # fmt: skip
            self._resync.set()
            self._notify("changed", None)
            return folder

        return self._submit("Checking folder", None, run)

    def create_baseline(self, folder_id: int, replace_existing: bool = False) -> Future:
        folder = self.db.get_folder(folder_id)
        label = f"Creating baseline for {folder.name}"

        def run(cancel):
            snapshot = scanner.create_baseline(
                self.db,
                folder_id,
                self.settings,
                replace_existing=replace_existing,
                cancel=cancel,
                progress=self._progress(label),
                clock=self.clock,
            )
            self._notify("changed", None)
            return snapshot

        return self._submit(label, folder_id, run)

    def scan(self, folder_id: int, source: str = "scan") -> Future:
        folder = self.db.get_folder(folder_id)
        label = f"Scanning {folder.name}"

        def run(cancel):
            result = scanner.scan_folder(
                self.db,
                folder_id,
                self.settings,
                source=source,
                cancel=cancel,
                progress=self._progress(label),
                clock=self.clock,
            )
            if result.events:
                self._notify("events", result.events)
            self._notify("changed", None)
            return result

        return self._submit(label, folder_id, run)

    def cancel_current(self) -> None:
        with self._lock:
            if self._current:
                self._current[1].set()

    def remove_folder(self, folder_id: int) -> None:
        with self._lock:
            if self._current and self._current[0] == folder_id:
                self._current[1].set()
        self.db.remove_folder(folder_id, to_timestamp(self.clock()))
        self.changes.discard(folder_id)
        self._resync.set()
        self._notify("changed", None)

    def set_importance(self, folder_id: int, importance: Level) -> None:
        self.db.set_importance(folder_id, importance)
        self._notify("changed", None)

    def set_enabled(self, folder_id: int, enabled: bool) -> None:
        self.db.set_enabled(folder_id, enabled)
        self._resync.set()
        if enabled and self.db.active_snapshot(folder_id):
            self.scan(folder_id, source="catch-up")  # Cover the time it was paused.
        self._notify("changed", None)

    def update_settings(self, settings: Settings) -> None:
        was_realtime = self.settings.realtime_monitoring
        self.db.save_settings(settings)
        self.settings = self.db.load_settings()
        self._resync.set()
        if self.settings.realtime_monitoring and not was_realtime:
            for folder in self.db.list_folders():
                if folder.enabled and self.db.active_snapshot(folder.id):
                    self.scan(folder.id, source="catch-up")
        self._notify("changed", None)

    def monitoring_state(self, folder: Folder) -> str:
        if not folder.enabled:
            return PAUSED
        if folder.id in self._unavailable:
            return UNAVAILABLE
        if not self.settings.realtime_monitoring:
            return OFF
        if self.db.active_snapshot(folder.id) is None:
            return NO_BASELINE
        return MONITORING if folder.id in self._watcher.watched else STARTING

    # -- worker -------------------------------------------------------------

    def _notify(self, kind: str, payload: object) -> None:
        try:
            self._listener(kind, payload)
        except Exception:  # A faulty listener must not stop monitoring.
            log.exception("Listener failed for %s", kind)

    def _progress(self, label: str):
        last = 0.0

        def report(done: int, total: int, current: str) -> None:
            nonlocal last
            now = time.monotonic()
            if done == total or now - last >= PROGRESS_INTERVAL:
                last = now
                self._notify("progress", TaskProgress(label, done, total, current))

        return report

    def _work(self) -> None:
        next_health = time.monotonic() + HEALTH_INTERVAL
        while not self._stop.is_set():
            try:
                if self._resync.is_set():
                    self._resync.clear()
                    self._sync_watches()
                try:
                    task = self._tasks.get(timeout=0.2)
                except queue.Empty:
                    pass
                else:
                    self._run_task(task)
                if self._stop.is_set():
                    break
                self.process_changes()
                if time.monotonic() >= next_health:
                    next_health = time.monotonic() + HEALTH_INTERVAL
                    self._check_health()
            except Exception as error:  # Keep monitoring; surface the problem.
                log.exception("Engine error")
                self.last_error = str(error)
                self._notify("error", f"Monitoring problem: {error}")
                self._stop.wait(1.0)

    def _run_task(self, task: _Task) -> None:
        if not task.future.set_running_or_notify_cancel():
            return
        cancel = threading.Event()
        with self._lock:
            self._current = (task.folder_id, cancel)
            if self._stop.is_set():
                cancel.set()
        self._notify("progress", TaskProgress(task.label))
        try:
            if task.folder_id is not None:
                folder = self.db.get_folder(task.folder_id)
                if folder is None or folder.removed_at:
                    raise scanner.FolderRemoved("This folder is no longer monitored.")
            result = task.run(cancel)
        except BaseException as error:
            task.future.set_exception(error)
            if not isinstance(error, (Cancelled, scanner.FolderRemoved)):
                log.warning("%s failed: %s", task.label, error)
            self._notify("changed", None)
        else:
            task.future.set_result(result)
        finally:
            with self._lock:
                self._current = None

    def process_changes(self) -> None:
        """Verify every batch of notified paths that has settled."""
        for batch in self.changes.take_ready(self.settings.settle_seconds):
            if self._stop.is_set():
                return
            self._process_batch(batch)

    def _process_batch(self, batch: Batch) -> None:
        folder = self.db.get_folder(batch.folder_id)
        if folder is None or folder.removed_at or not folder.enabled:
            return
        cancel = threading.Event()
        with self._lock:
            self._current = (folder.id, cancel)
            if self._stop.is_set():
                cancel.set()
        try:
            events, unstable = scanner.check_paths(
                self.db,
                folder.id,
                batch.files,
                batch.directories,
                cancel=cancel,
                clock=self.clock,
            )
        except (Cancelled, scanner.FolderRemoved):
            return
        except Exception:
            self._requeue(batch)  # Do not lose the notification.
            raise
        finally:
            with self._lock:
                self._current = None
        if unstable:
            if batch.attempts < MAX_UNSTABLE_ROUNDS:
                for rel_path in unstable:
                    self.changes.add(folder.id, rel_path, attempts=batch.attempts + 1)
            else:
                events += self._record_unstable(folder.id, unstable)
        if events:
            self._notify("events", events)
            self._notify("changed", None)

    def _requeue(self, batch: Batch) -> None:
        if batch.attempts >= MAX_UNSTABLE_ROUNDS:
            return
        for paths, is_directory in ((batch.files, False), (batch.directories, True)):
            for rel_path in paths:
                self.changes.add(
                    batch.folder_id, rel_path, is_directory, batch.attempts + 1
                )

    def _record_unstable(self, folder_id: int, paths: set[str]):
        """A file that never stops changing is reported as unverified, not ignored."""
        message = "File kept changing while it was being read"
        observations = {p: Observation(p, present=True, error=message) for p in paths}
        return scanner.reconcile(
            self.db, folder_id, observations, {}, "realtime", clock=self.clock
        )

    def _sync_watches(self) -> None:
        active = {f.id: f for f in self.db.list_folders()}
        wanted = {
            folder_id: folder
            for folder_id, folder in active.items()
            if folder.enabled and self.settings.realtime_monitoring
        }
        for folder_id in self._watcher.watched - set(wanted):
            self._watcher.unwatch(folder_id)
        for folder_id in set(self._unavailable) - set(active):
            del self._unavailable[folder_id]
        for folder_id, folder in wanted.items():
            if folder_id in self._watcher.watched:
                continue
            if not self._is_available(folder):
                self._mark_unavailable(folder, "Folder is missing or inaccessible")
                continue
            try:
                self._watcher.watch(folder_id, folder.path)
            except (OSError, RuntimeError) as error:
                self._mark_unavailable(folder, f"Cannot watch folder: {error}")
        self._notify("changed", None)

    @staticmethod
    def _is_available(folder: Folder) -> bool:
        return os.path.isdir(folder.path) and not os.path.islink(folder.path)

    def _mark_unavailable(self, folder: Folder, reason: str) -> None:
        if folder.id in self._unavailable:
            return
        self._unavailable[folder.id] = reason
        self._watcher.unwatch(folder.id)
        if self.db.active_snapshot(folder.id):
            events = scanner.report_unavailable(
                self.db, folder.id, reason, "realtime", self.clock
            )
            if events:
                self._notify("events", events)
        self._notify("changed", None)

    def _check_health(self) -> None:
        if not self._watcher.is_alive():
            self._watcher.stop()
            self._resync.set()
            self._notify("error", "File monitoring stopped unexpectedly; restarting.")
            for folder in self.db.list_folders():
                if folder.enabled and self.db.active_snapshot(folder.id):
                    self.scan(folder.id, source="catch-up")  # Cover the gap.
        for folder in self.db.list_folders():
            if not folder.enabled:
                continue
            if not self._is_available(folder):
                self._mark_unavailable(folder, "Folder is missing or inaccessible")
            elif folder.id in self._unavailable:
                self._recover(folder)

    def _recover(self, folder: Folder) -> None:
        """Resume a folder that is back, but only once it can really be watched."""
        if self.settings.realtime_monitoring:
            try:
                self._watcher.watch(folder.id, folder.path)
            except (OSError, RuntimeError):
                return  # Still unavailable; try again at the next health check.
        del self._unavailable[folder.id]
        if self.db.active_snapshot(folder.id):
            self.scan(folder.id, source="catch-up")
        self._notify("changed", None)
