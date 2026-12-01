"""SQLite persistence.

One connection is shared between the interface and the worker thread. Every use
of it is serialised by a re-entrant lock, writes happen inside explicit
transactions, and all values are passed as query parameters.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Iterable, Iterator

from .config import Settings
from .models import (
    Category,
    Differences,
    EntryKind,
    Event,
    EventType,
    FileRecord,
    Folder,
    Level,
    ScanRecord,
    Snapshot,
)

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE folders (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    path        TEXT NOT NULL,
    name        TEXT NOT NULL,
    importance  TEXT NOT NULL CHECK (importance IN ('high','medium','low')),
    enabled     INTEGER NOT NULL DEFAULT 1,
    added_at    TEXT NOT NULL,
    removed_at  TEXT
);
CREATE UNIQUE INDEX folders_active_path ON folders(path) WHERE removed_at IS NULL;

CREATE TABLE snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id       INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,
    file_count      INTEGER NOT NULL,
    total_bytes     INTEGER NOT NULL,
    error_count     INTEGER NOT NULL,
    ignore_patterns TEXT NOT NULL,
    is_active       INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX snapshots_one_active ON snapshots(folder_id) WHERE is_active = 1;

CREATE TABLE baseline_files (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    size        INTEGER,
    sha256      TEXT,
    mtime_ns    INTEGER,
    ctime_ns    INTEGER,
    inode       INTEGER,
    kind        TEXT NOT NULL,
    extension   TEXT NOT NULL,
    category    TEXT NOT NULL,
    executable  INTEGER NOT NULL DEFAULT 0,
    error       TEXT,
    PRIMARY KEY (snapshot_id, rel_path)
) WITHOUT ROWID;

-- What Sentinel most recently saw. A change is recorded only when a new
-- observation differs from this, which prevents duplicate events.
CREATE TABLE file_state (
    folder_id   INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    size        INTEGER,
    sha256      TEXT,
    mtime_ns    INTEGER,
    ctime_ns    INTEGER,
    inode       INTEGER,
    kind        TEXT NOT NULL,
    extension   TEXT NOT NULL,
    category    TEXT NOT NULL,
    executable  INTEGER NOT NULL DEFAULT 0,
    error       TEXT,
    PRIMARY KEY (folder_id, rel_path)
) WITHOUT ROWID;

CREATE TABLE events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id         INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    snapshot_id       INTEGER REFERENCES snapshots(id) ON DELETE SET NULL,
    detected_at       TEXT NOT NULL,
    event_type        TEXT NOT NULL,
    rel_path          TEXT NOT NULL,
    old_rel_path      TEXT,
    priority          TEXT NOT NULL CHECK (priority IN ('high','medium','low')),
    folder_importance TEXT NOT NULL,
    category          TEXT NOT NULL,
    assessment        TEXT NOT NULL,
    priority_reason   TEXT NOT NULL,
    explanation       TEXT NOT NULL,
    why_it_matters    TEXT NOT NULL,
    next_steps        TEXT NOT NULL,
    source            TEXT NOT NULL,
    baseline_sha256   TEXT,
    previous_sha256   TEXT,
    current_sha256    TEXT,
    size_before       INTEGER,
    size_after        INTEGER,
    file_mtime_ns     INTEGER,
    error             TEXT
);
CREATE INDEX events_time ON events(detected_at);
CREATE INDEX events_folder ON events(folder_id, detected_at);
CREATE INDEX events_priority ON events(priority, detected_at);

CREATE TABLE scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id       INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    status          TEXT NOT NULL,
    files_checked   INTEGER NOT NULL DEFAULT 0,
    differences     INTEGER NOT NULL DEFAULT 0,
    events_recorded INTEGER NOT NULL DEFAULT 0,
    errors          INTEGER NOT NULL DEFAULT 0,
    message         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX scans_folder ON scans(folder_id, id);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_FILE_COLUMNS = tuple(f.name for f in fields(FileRecord))
_EVENT_COLUMNS = tuple(
    f.name for f in fields(Event) if f.name not in ("id", "folder_path", "folder_name")
)


@dataclass(frozen=True)
class EventFilter:
    """All criteria are optional and combined with AND."""

    folder_id: int | None = None
    priority: Level | None = None
    event_type: EventType | None = None
    since: str | None = None  # inclusive UTC timestamp
    until: str | None = None  # exclusive UTC timestamp
    search: str = ""  # matches file name or relative path, old or new

    def where(self) -> tuple[str, list]:
        clauses: list[str] = []
        params: list = []
        for column, value in (
            ("e.folder_id = ?", self.folder_id),
            ("e.priority = ?", self.priority.value if self.priority else None),
            ("e.event_type = ?", self.event_type.value if self.event_type else None),
            ("e.detected_at >= ?", self.since),
            ("e.detected_at < ?", self.until),
        ):
            if value is not None:
                clauses.append(column)
                params.append(value)
        text = self.search.strip()
        if text:
            escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append(
                "(e.rel_path LIKE ? ESCAPE '\\' OR "
                "IFNULL(e.old_rel_path,'') LIKE ? ESCAPE '\\')"
            )
            params += [f"%{escaped}%"] * 2
        sql = " WHERE " + " AND ".join(clauses) if clauses else ""
        return sql, params


class DatabaseError(Exception):
    pass


class Database:
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        created_dir = not self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if created_dir:
            os.chmod(self.path.parent, 0o700)
        # Create the file privately before SQLite opens it.
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.path, check_same_thread=False, isolation_level=None, timeout=10
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._migrate()
        except sqlite3.DatabaseError as error:
            self._conn.close()
            raise DatabaseError(f"Cannot use database {self.path}: {error}") from error

    def _migrate(self) -> None:
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            self._conn.close()
            raise DatabaseError(
                "This database was created by a newer version of Sentinel."
            )
        if version == 0:
            self._conn.executescript(
                f"BEGIN;{SCHEMA}PRAGMA user_version = {SCHEMA_VERSION};COMMIT;"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            if self._conn.in_transaction:
                yield  # Join the outer transaction.
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def _all(self, sql: str, params: Iterable = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    def _one(self, sql: str, params: Iterable = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone()

    def _run(self, sql: str, params: Iterable = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    # -- folders -----------------------------------------------------------

    @staticmethod
    def _folder(row: sqlite3.Row) -> Folder:
        return Folder(
            row["id"],
            row["path"],
            row["name"],
            Level(row["importance"]),
            bool(row["enabled"]),
            row["added_at"],
            row["removed_at"],
        )

    def insert_folder(self, path: str, name: str, importance: Level, now: str) -> Folder:
        cursor = self._run(
            "INSERT INTO folders(path, name, importance, added_at) VALUES (?,?,?,?)",
            (path, name, importance.value, now),
        )
        return self.get_folder(cursor.lastrowid)

    def get_folder(self, folder_id: int) -> Folder | None:
        row = self._one("SELECT * FROM folders WHERE id = ?", (folder_id,))
        return self._folder(row) if row else None

    def list_folders(self, include_removed: bool = False) -> list[Folder]:
        where = "" if include_removed else " WHERE removed_at IS NULL"
        rows = self._all(f"SELECT * FROM folders{where} ORDER BY name COLLATE NOCASE, id")
        return [self._folder(row) for row in rows]

    def set_importance(self, folder_id: int, importance: Level) -> None:
        self._run(
            "UPDATE folders SET importance = ? WHERE id = ?",
            (importance.value, folder_id),
        )

    def set_enabled(self, folder_id: int, enabled: bool) -> None:
        self._run(
            "UPDATE folders SET enabled = ? WHERE id = ?", (int(enabled), folder_id)
        )

    def remove_folder(self, folder_id: int, now: str) -> None:
        """Stop monitoring. Event history is kept; file listings are discarded."""
        with self.transaction():
            self._run("UPDATE folders SET removed_at = ? WHERE id = ?", (now, folder_id))
            self._run("DELETE FROM file_state WHERE folder_id = ?", (folder_id,))
            self._run(
                "DELETE FROM baseline_files WHERE snapshot_id IN "
                "(SELECT id FROM snapshots WHERE folder_id = ?)",
                (folder_id,),
            )

    # -- baselines ---------------------------------------------------------

    @staticmethod
    def _snapshot(row: sqlite3.Row) -> Snapshot:
        return Snapshot(
            row["id"],
            row["folder_id"],
            row["created_at"],
            row["file_count"],
            row["total_bytes"],
            row["error_count"],
            tuple(json.loads(row["ignore_patterns"])),
            bool(row["is_active"]),
        )

    @staticmethod
    def _file_values(record: FileRecord) -> tuple:
        values = asdict(record)
        values["kind"] = record.kind.value
        values["category"] = record.category.value
        values["executable"] = int(record.executable)
        return tuple(values[name] for name in _FILE_COLUMNS)

    @staticmethod
    def _file_record(row: sqlite3.Row) -> FileRecord:
        values = {name: row[name] for name in _FILE_COLUMNS}
        values["kind"] = EntryKind(values["kind"])
        values["category"] = Category(values["category"])
        values["executable"] = bool(values["executable"])
        return FileRecord(**values)

    def active_snapshot(self, folder_id: int) -> Snapshot | None:
        row = self._one(
            "SELECT * FROM snapshots WHERE folder_id = ? AND is_active = 1",
            (folder_id,),
        )
        return self._snapshot(row) if row else None

    def list_snapshots(self, folder_id: int) -> list[Snapshot]:
        rows = self._all(
            "SELECT * FROM snapshots WHERE folder_id = ? ORDER BY id DESC", (folder_id,)
        )
        return [self._snapshot(row) for row in rows]

    def save_baseline(
        self,
        folder_id: int,
        created_at: str,
        records: list[FileRecord],
        ignore_patterns: Iterable[str],
    ) -> Snapshot:
        """Make a new active snapshot and reset the observed state to match it."""
        marks = ",".join("?" * (len(_FILE_COLUMNS) + 1))
        columns = ",".join(_FILE_COLUMNS)
        rows = [self._file_values(record) for record in records]
        with self.transaction():
            self._run(
                "UPDATE snapshots SET is_active = 0 WHERE folder_id = ?", (folder_id,)
            )
            snapshot_id = self._run(
                "INSERT INTO snapshots(folder_id, created_at, file_count, total_bytes,"
                " error_count, ignore_patterns) VALUES (?,?,?,?,?,?)",
                (
                    folder_id,
                    created_at,
                    sum(r.kind is not EntryKind.DIRECTORY for r in records),
                    sum(r.size or 0 for r in records),
                    sum(r.error is not None for r in records),
                    json.dumps(list(ignore_patterns)),
                ),
            ).lastrowid
            # An unlistable folder belongs in the observed state, not the file list.
            self._conn.executemany(
                f"INSERT INTO baseline_files(snapshot_id,{columns}) VALUES ({marks})",
                [
                    (snapshot_id, *row)
                    for row, record in zip(rows, records)
                    if record.kind is not EntryKind.DIRECTORY
                ],
            )
            self._run("DELETE FROM file_state WHERE folder_id = ?", (folder_id,))
            self._conn.executemany(
                f"INSERT INTO file_state(folder_id,{columns}) VALUES ({marks})",
                [(folder_id, *row) for row in rows],
            )
        return self.active_snapshot(folder_id)

    def baseline_files(
        self, snapshot_id: int, paths: Iterable[str] | None = None
    ) -> dict[str, FileRecord]:
        return self._file_rows("baseline_files", "snapshot_id", snapshot_id, paths)

    def _file_rows(
        self, table: str, owner: str, owner_id: int, paths: Iterable[str] | None
    ) -> dict[str, FileRecord]:
        # ``table`` and ``owner`` are fixed names from this module, never input.
        sql = f"SELECT * FROM {table} WHERE {owner} = ?"
        if paths is None:
            rows = self._all(sql, (owner_id,))
        else:
            wanted = list(paths)
            rows = []
            for start in range(0, len(wanted), 500):
                chunk = wanted[start : start + 500]
                marks = ",".join("?" * len(chunk))
                rows += self._all(
                    f"{sql} AND rel_path IN ({marks})", (owner_id, *chunk)
                )
        return {row["rel_path"]: self._file_record(row) for row in rows}

    # -- observed state ----------------------------------------------------

    def file_state(
        self, folder_id: int, paths: Iterable[str] | None = None
    ) -> dict[str, FileRecord]:
        return self._file_rows("file_state", "folder_id", folder_id, paths)

    def state_paths_under(self, folder_id: int, directory: str) -> list[str]:
        """Observed paths inside one directory ('' means the whole folder)."""
        sql = "SELECT rel_path FROM file_state WHERE folder_id = ?"
        params: list = [folder_id]
        if directory:
            # '0' is the character after '/', so this is an exact prefix range.
            sql += " AND rel_path >= ? AND rel_path < ?"
            params += [f"{directory}/", f"{directory}0"]
        return [row[0] for row in self._all(sql, params)]

    def put_state(self, folder_id: int, record: FileRecord) -> None:
        columns = ",".join(_FILE_COLUMNS)
        marks = ",".join("?" * (len(_FILE_COLUMNS) + 1))
        self._run(
            f"INSERT OR REPLACE INTO file_state(folder_id,{columns}) VALUES ({marks})",
            (folder_id, *self._file_values(record)),
        )

    def delete_state(self, folder_id: int, rel_path: str) -> None:
        self._run(
            "DELETE FROM file_state WHERE folder_id = ? AND rel_path = ?",
            (folder_id, rel_path),
        )

    def differences(self, folder_id: int) -> Differences:
        snapshot = self.active_snapshot(folder_id)
        if snapshot is None:
            return Differences()
        params = {"s": snapshot.id, "f": folder_id}
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                  (SELECT COUNT(*) FROM file_state s WHERE s.folder_id = :f
                     AND s.kind != 'directory' AND NOT EXISTS (
                       SELECT 1 FROM baseline_files b
                        WHERE b.snapshot_id = :s AND b.rel_path = s.rel_path)),
                  (SELECT COUNT(*) FROM baseline_files b JOIN file_state s
                       ON s.folder_id = :f AND s.rel_path = b.rel_path
                    WHERE b.snapshot_id = :s AND b.sha256 IS NOT NULL
                      AND s.sha256 IS NOT NULL
                      AND (s.sha256 != b.sha256 OR s.kind != b.kind)),
                  (SELECT COUNT(*) FROM baseline_files b WHERE b.snapshot_id = :s
                     AND NOT EXISTS (SELECT 1 FROM file_state s
                        WHERE s.folder_id = :f AND s.rel_path = b.rel_path)),
                  (SELECT COUNT(*) FROM (
                       SELECT rel_path FROM file_state
                        WHERE folder_id = :f AND error IS NOT NULL
                       UNION
                       SELECT b.rel_path FROM baseline_files b JOIN file_state s
                           ON s.folder_id = :f AND s.rel_path = b.rel_path
                        WHERE b.snapshot_id = :s AND b.sha256 IS NULL))
                """,
                params,
            ).fetchone()
        return Differences(*row)

    # -- events ------------------------------------------------------------

    def insert_event(self, event: Event) -> int:
        values = []
        for name in _EVENT_COLUMNS:
            value = getattr(event, name)
            values.append(getattr(value, "value", value))
        columns = ",".join(_EVENT_COLUMNS)
        marks = ",".join("?" * len(_EVENT_COLUMNS))
        return self._run(
            f"INSERT INTO events({columns}) VALUES ({marks})", values
        ).lastrowid

    @staticmethod
    def _event(row: sqlite3.Row) -> Event:
        values = {name: row[name] for name in _EVENT_COLUMNS}
        values["event_type"] = EventType(values["event_type"])
        values["priority"] = Level(values["priority"])
        values["folder_importance"] = Level(values["folder_importance"])
        values["category"] = Category(values["category"])
        return Event(
            id=row["id"],
            folder_path=row["folder_path"],
            folder_name=row["folder_name"],
            **values,
        )

    _EVENT_SELECT = (
        "SELECT e.*, f.path AS folder_path, f.name AS folder_name "
        "FROM events e JOIN folders f ON f.id = e.folder_id"
    )

    def query_events(
        self, criteria: EventFilter = EventFilter(), limit: int | None = None
    ) -> list[Event]:
        """Newest first."""
        where, params = criteria.where()
        sql = f"{self._EVENT_SELECT}{where} ORDER BY e.detected_at DESC, e.id DESC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [self._event(row) for row in self._all(sql, params)]

    def get_event(self, event_id: int) -> Event | None:
        row = self._one(f"{self._EVENT_SELECT} WHERE e.id = ?", (event_id,))
        return self._event(row) if row else None

    def count_events(self, criteria: EventFilter = EventFilter()) -> int:
        where, params = criteria.where()
        return self._one(f"SELECT COUNT(*) FROM events e{where}", params)[0]

    def event_breakdown(
        self, column: str, criteria: EventFilter = EventFilter()
    ) -> dict[str, int]:
        if column not in ("priority", "event_type"):
            raise ValueError(f"Cannot group by {column!r}")
        where, params = criteria.where()
        rows = self._all(
            f"SELECT e.{column}, COUNT(*) FROM events e{where} GROUP BY e.{column}",
            params,
        )
        return {row[0]: row[1] for row in rows}

    # -- scans -------------------------------------------------------------

    def insert_scan(
        self,
        folder_id: int,
        kind: str,
        started_at: str,
        finished_at: str,
        status: str,
        *,
        files_checked: int = 0,
        differences: int = 0,
        events_recorded: int = 0,
        errors: int = 0,
        message: str = "",
    ) -> None:
        self._run(
            "INSERT INTO scans(folder_id, kind, started_at, finished_at, status,"
            " files_checked, differences, events_recorded, errors, message)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                folder_id, kind, started_at, finished_at, status, files_checked,
                differences, events_recorded, errors, message,
            ),
        )  # fmt: skip

    def list_scans(
        self,
        limit: int = 20,
        folder_id: int | None = None,
        kind: str | None = None,
    ) -> list[ScanRecord]:
        clauses = ["f.removed_at IS NULL"]
        params: list = []
        if folder_id is not None:
            clauses.append("s.folder_id = ?")
            params.append(folder_id)
        if kind is not None:
            clauses.append("s.kind = ?")
            params.append(kind)
        rows = self._all(
            "SELECT s.*, f.name AS folder_name FROM scans s "
            "JOIN folders f ON f.id = s.folder_id "
            f"WHERE {' AND '.join(clauses)} ORDER BY s.id DESC LIMIT ?",
            (*params, limit),
        )
        names = [f.name for f in fields(ScanRecord)]
        return [ScanRecord(**{name: row[name] for name in names}) for row in rows]

    # -- settings ----------------------------------------------------------

    def load_settings(self) -> Settings:
        stored = {}
        for row in self._all("SELECT key, value FROM settings"):
            try:
                stored[row["key"]] = json.loads(row["value"])
            except json.JSONDecodeError:
                continue
        return Settings.from_mapping(stored)

    def save_settings(self, settings: Settings) -> None:
        with self.transaction():
            for key, value in asdict(settings.clamped()).items():
                self._run(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES (?,?)",
                    (key, json.dumps(value)),
                )
