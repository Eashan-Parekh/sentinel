"""Real-time filesystem notifications (Watchdog) and their debouncing.

Notifications are treated only as hints about *which paths to look at*. One file
operation often produces several of them, and their types are not dependable, so
the paths are collected until things go quiet and then verified by reading the
files (see :func:`app.scanner.check_paths`).
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

RELEVANT_EVENTS = frozenset({"created", "modified", "deleted", "moved", "closed"})


@dataclass
class Batch:
    folder_id: int
    files: set[str] = field(default_factory=set)
    directories: set[str] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0
    attempts: int = 0


class ChangeQueue:
    """Thread-safe set of paths waiting to be verified, grouped by folder.

    A folder's batch becomes ready after ``settle`` quiet seconds, or after
    ``max_wait`` seconds if changes never stop. Taking the whole batch at once
    keeps both halves of a rename together.
    """

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        max_wait_factor: float = 10.0,
    ) -> None:
        self._clock = clock
        self._max_wait_factor = max_wait_factor
        self._lock = threading.Lock()
        self._batches: dict[int, Batch] = {}

    def add(
        self,
        folder_id: int,
        rel_path: str,
        is_directory: bool = False,
        attempts: int = 0,
    ) -> None:
        now = self._clock()
        with self._lock:
            batch = self._batches.get(folder_id)
            if batch is None:
                batch = self._batches[folder_id] = Batch(folder_id, first_seen=now)
            (batch.directories if is_directory else batch.files).add(rel_path)
            batch.last_seen = now
            batch.attempts = max(batch.attempts, attempts)

    def take_ready(self, settle: float) -> list[Batch]:
        now = self._clock()
        with self._lock:
            ready = [
                batch
                for batch in self._batches.values()
                if now - batch.last_seen >= settle
                or now - batch.first_seen >= settle * self._max_wait_factor
            ]
            for batch in ready:
                del self._batches[batch.folder_id]
        return ready

    def discard(self, folder_id: int) -> None:
        with self._lock:
            self._batches.pop(folder_id, None)

    def __len__(self) -> int:
        with self._lock:
            return sum(len(b.files) + len(b.directories) for b in self._batches.values())


class _Handler(FileSystemEventHandler):
    def __init__(self, folder_id: int, root: str, queue: ChangeQueue) -> None:
        self._folder_id = folder_id
        self._root = root
        self._queue = queue

    def _relative(self, path: str | bytes) -> str | None:
        """Path relative to the folder ('' for the folder itself); None if outside."""
        path = os.fsdecode(path)
        if not path:
            return None
        path = os.path.normpath(path)
        if path == self._root:
            return ""
        prefix = self._root.rstrip(os.sep) + os.sep
        return path[len(prefix) :] if path.startswith(prefix) else None

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.event_type not in RELEVANT_EVENTS:
            return
        # A "directory modified" notice only repeats what its children report.
        if event.is_directory and event.event_type in ("modified", "closed"):
            return
        for raw in (event.src_path, getattr(event, "dest_path", "")):
            relative = self._relative(raw)
            if relative is None:
                continue
            self._queue.add(
                self._folder_id, relative, event.is_directory or relative == ""
            )


class FolderWatcher:
    """Owns one Watchdog observer and the set of folders it watches."""

    def __init__(self, queue: ChangeQueue, observer_factory=Observer) -> None:
        self.queue = queue
        self._factory = observer_factory
        self._observer = None
        self._watches: dict[int, object] = {}

    @property
    def watched(self) -> set[int]:
        return set(self._watches)

    def is_alive(self) -> bool:
        return self._observer is None or self._observer.is_alive()

    def watch(self, folder_id: int, root: str) -> None:
        """Start watching. Raises OSError if the system refuses."""
        if folder_id in self._watches:
            return
        if self._observer is None:
            self._observer = self._factory()
            self._observer.start()
        handler = _Handler(folder_id, os.path.normpath(root), self.queue)
        self._watches[folder_id] = self._observer.schedule(
            handler, root, recursive=True
        )

    def unwatch(self, folder_id: int) -> None:
        watch = self._watches.pop(folder_id, None)
        self.queue.discard(folder_id)
        if watch is not None and self._observer is not None:
            try:
                self._observer.unschedule(watch)
            except (KeyError, OSError):
                pass  # The watch already died with its folder.

    def stop(self) -> None:
        observer, self._observer = self._observer, None
        self._watches.clear()
        if observer is not None:
            observer.stop()
            observer.join(timeout=5)
