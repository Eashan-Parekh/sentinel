"""Debouncing, duplicate suppression, and live monitoring with Watchdog."""

from __future__ import annotations

import os
import shutil
import time

import pytest
from watchdog.events import (
    DirModifiedEvent,
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileOpenedEvent,
)

from app import engine as engine_module
from app.config import Settings
from app.engine import Engine
from app.models import Level
from app.monitoring import ChangeQueue, FolderWatcher, _Handler
from conftest import summary


class ManualTime:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


def test_notifications_are_merged_until_quiet():
    clock = ManualTime()
    queue = ChangeQueue(clock)
    for _ in range(5):
        queue.add(1, "a")
        clock.value += 0.5
    assert queue.take_ready(1.0) == []
    clock.value += 1.0
    (batch,) = queue.take_ready(1.0)
    assert batch.files == {"a"}
    assert queue.take_ready(1.0) == []


def test_constantly_changing_files_are_still_checked_eventually():
    clock = ManualTime()
    queue = ChangeQueue(clock, max_wait_factor=3)
    ready = []
    for _ in range(10):
        queue.add(1, "log")
        clock.value += 0.5
        ready += queue.take_ready(1.0)
    assert ready


def test_handler_maps_paths_and_drops_noise():
    queue = ChangeQueue(ManualTime())
    handler = _Handler(7, "/watched", queue)
    handler.dispatch(FileMovedEvent("/watched/a", "/watched/sub/b"))
    handler.dispatch(FileCreatedEvent("/watched-elsewhere/x"))
    handler.dispatch(FileMovedEvent("/outside/y", "/watched/c"))
    handler.dispatch(DirModifiedEvent("/watched/sub"))
    handler.dispatch(FileOpenedEvent("/watched/opened"))
    queue._clock.value += 10
    (batch,) = queue.take_ready(1)
    assert batch.files == {"a", "sub/b", "c"} and not batch.directories


def test_repeated_notifications_record_one_event(ws):
    ws.write("a", "1")
    ws.baseline()
    ws.write("a", "2")
    queue = ChangeQueue(ManualTime())
    handler = _Handler(ws.folder.id, str(ws.root), queue)
    for event_class in (FileCreatedEvent, FileModifiedEvent, FileModifiedEvent):
        handler.dispatch(event_class(str(ws.root / "a")))
    queue._clock.value += 10
    (batch,) = queue.take_ready(1)

    first, _ = ws.check(*batch.files)
    second, _ = ws.check("a")

    assert summary(first) == [("modified", "a")]  # not "created", despite the notice
    assert second == []
    assert ws.scan().events == []  # a later manual scan adds nothing either


def test_safe_save_is_a_single_modification(ws):
    ws.write("doc.txt", "v1")
    ws.baseline()
    ws.write("doc.txt.tmp", "v2")
    os.replace(ws.root / "doc.txt.tmp", ws.root / "doc.txt")
    events, _ = ws.check("doc.txt", "doc.txt.tmp")
    assert summary(events) == [("modified", "doc.txt")]


def test_short_lived_file_leaves_no_event(ws):
    ws.baseline()
    events, _ = ws.check("flash.txt")
    assert events == []


def test_directory_notice_expands_to_its_files(ws):
    ws.write("old/a", "alpha")
    ws.write("old/b", "beta")
    ws.baseline()
    (ws.root / "old").rename(ws.root / "new")
    events, _ = ws.check(directories={"old", "new"})
    assert sorted((e.old_rel_path, e.rel_path) for e in events) == [
        ("old/a", "new/a"),
        ("old/b", "new/b"),
    ]


def test_notices_without_a_baseline_are_ignored(ws):
    ws.add()
    ws.write("a")
    assert ws.check("a") == ([], set())


# -- live monitoring --------------------------------------------------------


class Live:
    """A running engine watching a temporary folder."""

    def __init__(self, ws):
        self.ws = ws
        self.events = []
        ws.db.save_settings(Settings(settle_seconds=0.3))
        self.engine = Engine(ws.db, self._listen)
        self.engine.start()

    def _listen(self, kind, payload):
        if kind == "events":
            self.events.extend(payload)

    def wait_for(self, condition, timeout=20.0):
        deadline = time.monotonic() + timeout
        while not condition():
            assert time.monotonic() < deadline, (
                f"timed out; events so far: {summary(self.events)}"
            )
            time.sleep(0.05)

    def expect(self, event_type, rel_path):
        self.wait_for(lambda: (event_type, rel_path) in summary(self.events))


@pytest.fixture
def live(ws, monkeypatch):
    monkeypatch.setattr(engine_module, "HEALTH_INTERVAL", 0.3)
    running = Live(ws)
    yield running
    assert running.engine.stop()


def start_monitoring(live):
    folder = live.engine.add_folder(str(live.ws.root), Level.MEDIUM).result(20)
    live.ws.folder = folder
    live.engine.create_baseline(folder.id).result(20)
    live.wait_for(
        lambda: live.engine.monitoring_state(folder) == engine_module.MONITORING
    )
    return folder


def test_live_create_modify_rename_delete(live):
    ws = live.ws
    ws.write("existing", "start")
    start_monitoring(live)

    ws.write("existing", "changed")
    live.expect("modified", "existing")
    ws.write("fresh", "hello")
    live.expect("created", "fresh")
    (ws.root / "fresh").rename(ws.root / "renamed")
    live.expect("renamed", "renamed")
    (ws.root / "renamed").unlink()
    live.expect("deleted", "renamed")

    time.sleep(1.0)  # allow any duplicate notifications to arrive
    assert len(live.events) == 4, summary(live.events)


def test_live_new_directory_tree(live):
    ws = live.ws
    start_monitoring(live)
    outside = ws.base / "incoming"
    outside.mkdir()
    (outside / "tool.sh").write_text("#!/bin/sh\n")
    outside.rename(ws.root / "incoming")
    live.expect("created", "incoming/tool.sh")
    shutil.rmtree(ws.root / "incoming")
    live.expect("deleted", "incoming/tool.sh")


def test_live_folder_disappearing_and_returning(live):
    ws = live.ws
    ws.write("a", "1")
    folder = start_monitoring(live)
    ws.root.rename(ws.base / "away")
    live.expect("check_failed", "./")
    assert live.engine.monitoring_state(folder) == engine_module.UNAVAILABLE
    (ws.base / "away" / "a").write_text("changed while away")
    (ws.base / "away").rename(ws.root)
    live.expect("modified", "a")
    assert not any(e.event_type.value == "deleted" for e in live.events)


def test_pause_resume_catches_up(live):
    ws = live.ws
    ws.write("a", "1")
    folder = start_monitoring(live)
    live.engine.set_enabled(folder.id, False)
    live.wait_for(lambda: not live.engine._watcher.watched)
    ws.write("a", "2")
    time.sleep(0.8)
    assert live.events == []
    live.engine.set_enabled(folder.id, True)
    live.expect("modified", "a")


def test_startup_scan_finds_offline_changes(ws):
    ws.write("a", "1")
    ws.baseline()
    ws.write("a", "changed while closed")
    live = Live(ws)
    try:
        live.expect("modified", "a")
        assert live.events[0].source == "startup"
    finally:
        assert live.engine.stop()


def test_remove_folder_stops_monitoring_and_keeps_history(live):
    ws = live.ws
    folder = start_monitoring(live)
    ws.write("a", "1")
    live.expect("created", "a")
    live.engine.remove_folder(folder.id)
    live.wait_for(lambda: not live.engine._watcher.watched)
    ws.write("b", "2")
    time.sleep(0.8)
    assert ws.db.count_events() == 1
    assert ws.db.list_folders() == []


def test_file_that_never_settles_is_reported_unverified(ws):
    ws.write("log", "x")
    ws.baseline()
    engine = Engine(ws.db, clock=ws.clock)
    events = engine._record_unstable(ws.folder.id, {"log"})
    assert summary(events) == [("check_failed", "log")]
    assert ws.differences().unverified == 1


def test_watch_failure_does_not_cause_a_scan_loop(ws):
    class RefusingWatcher(FolderWatcher):
        def watch(self, folder_id, root):
            raise OSError("watch limit reached")

    ws.write("a")
    ws.baseline()
    engine = Engine(ws.db, watcher=RefusingWatcher(ChangeQueue()), clock=ws.clock)
    engine._sync_watches()
    for _ in range(3):
        engine._check_health()
    folder = ws.db.get_folder(ws.folder.id)
    assert engine.monitoring_state(folder) == engine_module.UNAVAILABLE
    assert not engine.busy  # no catch-up scans were queued
    assert ws.db.count_events() == 1


def test_notifications_survive_a_failed_check(ws, monkeypatch):
    ws.write("a", "1")
    ws.baseline()
    ws.write("a", "2")
    clock = ManualTime()
    engine = Engine(ws.db, watcher=FolderWatcher(ChangeQueue(clock)), clock=ws.clock)

    def fail(*_args, **_kwargs):
        raise RuntimeError("database is busy")

    with monkeypatch.context() as patch:
        patch.setattr(engine_module.scanner, "check_paths", fail)
        engine.changes.add(ws.folder.id, "a")
        clock.value += 60
        with pytest.raises(RuntimeError):
            engine.process_changes()
    clock.value += 60
    engine.process_changes()
    assert summary(ws.db.query_events()) == [("modified", "a")]
