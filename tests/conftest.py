"""Shared fixtures. Every test works only inside pytest's temporary directories."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

from app import folders, scanner
from app.config import Settings
from app.database import Database
from app.models import Level

# The interface tests render without opening windows.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class FakeClock:
    """Deterministic time: each reading is one second after the previous one."""

    def __init__(self) -> None:
        self.now = datetime(2025, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


class Workspace:
    """A monitored folder with its database, plus shortcuts for common steps."""

    def __init__(self, base) -> None:
        self.base = base
        self.root = base / "watched"
        self.root.mkdir()
        self.db = Database(base / "data" / "sentinel.db")
        self.settings = Settings()
        self.clock = FakeClock()
        self.folder = None

    def write(self, rel_path: str, content: str | bytes = "data", mode=None):
        path = self.root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode() if isinstance(content, str) else content
        path.write_bytes(data)
        if mode is not None:
            path.chmod(mode)
        return path

    def add(self, importance: Level = Level.MEDIUM):
        self.folder = folders.add_folder(
            self.db, self.root, importance, self.settings, clock=self.clock
        )
        return self.folder

    def baseline(self, importance: Level = Level.MEDIUM, replace: bool = False):
        if self.folder is None:
            self.add(importance)
        return scanner.create_baseline(
            self.db,
            self.folder.id,
            self.settings,
            replace_existing=replace,
            clock=self.clock,
        )

    def scan(self):
        return scanner.scan_folder(
            self.db, self.folder.id, self.settings, clock=self.clock
        )

    def check(self, *files: str, directories=()):
        return scanner.check_paths(
            self.db, self.folder.id, files, directories, clock=self.clock
        )

    def differences(self):
        return self.db.differences(self.folder.id)


def summary(events) -> list[tuple]:
    return sorted((e.event_type.value, e.rel_path) for e in events)


@pytest.fixture
def ws(tmp_path):
    workspace = Workspace(tmp_path)
    yield workspace
    workspace.db.close()


@pytest.fixture
def lock_down():
    """chmod 000 a path for the duration of a test, then restore it."""
    if os.geteuid() == 0:
        pytest.skip("permission checks do not apply to root")
    changed = []

    def apply(path):
        changed.append((path, path.stat().st_mode))
        path.chmod(0)

    yield apply
    for path, mode in reversed(changed):
        path.chmod(mode)
