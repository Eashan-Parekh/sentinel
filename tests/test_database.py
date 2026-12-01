"""Persistence, filtering, settings and folder rules."""

from __future__ import annotations

import sqlite3
import stat
from pathlib import Path

import pytest

from app import folders
from app.config import Settings
from app.database import Database, DatabaseError, EventFilter
from app.models import EventType, Level


def test_everything_persists_across_restarts(ws):
    ws.write("a", "1")
    snapshot = ws.baseline(Level.HIGH)
    ws.write("a", "2")
    ws.scan()
    ws.db.save_settings(Settings(max_files=1234, scan_on_startup=False))
    path = ws.db.path
    events = ws.db.query_events()
    ws.db.close()

    ws.db = Database(path)

    (folder,) = ws.db.list_folders()
    assert (folder.path, folder.importance) == (str(ws.root.resolve()), Level.HIGH)
    assert ws.db.active_snapshot(folder.id) == snapshot
    assert ws.db.query_events() == events
    assert ws.db.load_settings().max_files == 1234
    assert ws.db.load_settings().scan_on_startup is False
    assert ws.scan().events == []  # still no duplicate after a restart


def test_database_is_private_to_the_user(tmp_path):
    db = Database(tmp_path / "new" / "s.db")
    db.close()
    assert stat.S_IMODE((tmp_path / "new" / "s.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "new").stat().st_mode) == 0o700


def test_corrupt_and_newer_databases_are_refused(tmp_path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"this is not a database" * 100)
    with pytest.raises(DatabaseError):
        Database(bad)
    assert bad.read_bytes().startswith(b"this is not")  # not overwritten
    newer = tmp_path / "newer.db"
    with sqlite3.connect(newer) as connection:
        connection.execute("PRAGMA user_version = 99")
    with pytest.raises(DatabaseError, match="newer"):
        Database(newer)


def test_database_stores_no_file_contents(ws):
    ws.write("secret.txt", "TOP-SECRET-CONTENT-MARKER")
    ws.baseline()
    ws.write("secret.txt", "ANOTHER-SECRET-MARKER")
    ws.scan()
    dump = "\n".join(ws.db._conn.iterdump())
    assert "SECRET-CONTENT" not in dump and "ANOTHER-SECRET" not in dump


def test_failed_transaction_rolls_back(ws):
    ws.add()
    with pytest.raises(RuntimeError):
        with ws.db.transaction():
            ws.db.set_importance(ws.folder.id, Level.LOW)
            raise RuntimeError("boom")
    assert ws.db.get_folder(ws.folder.id).importance is Level.MEDIUM


def test_hostile_names_are_stored_literally(ws):
    name = "x'; DROP TABLE events; --.txt"
    ws.baseline()
    ws.write(name)
    ws.scan()
    assert ws.db.query_events(EventFilter(search="DROP TABLE"))[0].rel_path == name
    assert ws.db.count_events() == 1


@pytest.fixture
def history(ws):
    ws.write("docs/report.txt", "1")
    ws.write("docs/100%_done.txt", "2")
    ws.write("run.sh", "3")
    ws.baseline(Level.LOW)
    ws.write("docs/report.txt", "changed")
    ws.scan()
    (ws.root / "run.sh").unlink()
    ws.write("docs/100%_done.txt", "changed too")
    ws.scan()
    return ws


def names(db, **criteria):
    return sorted(e.filename for e in db.query_events(EventFilter(**criteria)))


def test_filters_and_search(history):
    db = history.db
    everything = db.query_events()
    assert [e.detected_at for e in everything] == sorted(
        (e.detected_at for e in everything), reverse=True
    )
    assert names(db, event_type=EventType.DELETED) == ["run.sh"]
    assert names(db, priority=Level.MEDIUM) == ["run.sh"]
    assert names(db, search="REPORT") == ["report.txt"]
    assert names(db, search="docs/") == ["100%_done.txt", "report.txt"]
    assert names(db, search="%") == ["100%_done.txt"]  # not a wildcard
    assert names(db, search="_") == ["100%_done.txt"]
    assert names(db, folder_id=999) == []
    split = everything[-1].detected_at
    assert names(db, until=split) == []
    assert len(names(db, since=split)) == 3
    assert names(db, since=everything[0].detected_at) == ["100%_done.txt", "run.sh"]
    assert db.count_events(EventFilter(priority=Level.LOW)) == 2
    assert db.event_breakdown("event_type") == {"modified": 2, "deleted": 1}
    assert len(db.query_events(limit=1)) == 1
    with pytest.raises(ValueError):
        db.event_breakdown("rel_path; --")


def test_removing_a_folder_keeps_history_and_allows_re_adding(history):
    db, old = history.db, history.folder
    db.remove_folder(old.id, "2025-02-01T00:00:00.000000Z")
    assert db.list_folders() == []
    assert db.count_events() == 3
    assert db.file_state(old.id) == {}
    new = history.add()
    assert new.id != old.id and db.active_snapshot(new.id) is None


def test_invalid_stored_settings_fall_back_safely():
    settings = Settings.from_mapping(
        {
            "max_files": "lots",
            "settle_seconds": -5,
            "realtime_monitoring": "no",
            "ignore_patterns": "*.txt",
            "unknown": 1,
        }
    )
    assert settings.max_files == Settings().max_files
    assert settings.settle_seconds == Settings.LIMITS["settle_seconds"][0]
    assert settings.realtime_monitoring is True
    assert settings.ignore_patterns == Settings().ignore_patterns


def test_folder_rules(ws, tmp_path):
    ws.write("sub/a")
    ws.add()
    outside = tmp_path / "file"
    outside.write_text("x")
    for path, reason in (
        (ws.root, "already covered"),
        (ws.root / "sub", "already covered"),
        (ws.base, "overlaps|contains"),
        (ws.db.path.parent, "overlaps"),
        (outside, "not a file"),
        (tmp_path / "absent", "cannot be opened"),
        (Path.home(), "too broad"),
        (Path("/"), "too broad"),
    ):
        with pytest.raises(folders.FolderRejected, match=reason):
            folders.validate_folder(ws.db, path)


def test_oversized_folder_is_not_added(ws):
    for index in range(101):
        ws.write(f"{index}")
    ws.settings.max_files = 100
    with pytest.raises(Exception, match="More than 100 files"):
        ws.add()
    assert ws.db.list_folders() == []
