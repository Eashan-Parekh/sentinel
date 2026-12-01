"""Plain data types shared by the core and the interface."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class Level(str, Enum):
    """Used both for folder importance and for event priority."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2}[self.value]

    @property
    def label(self) -> str:
        return self.value.capitalize()


class EventType(str, Enum):
    CREATED = "created"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    RESTORED = "restored"
    CHECK_FAILED = "check_failed"

    @property
    def label(self) -> str:
        return "Check failed" if self is EventType.CHECK_FAILED else self.value.capitalize()


class Category(str, Enum):
    EXECUTABLE = "executable"
    SCRIPT = "script"
    CONFIG = "configuration"
    DOCUMENT = "document"
    OTHER = "other"
    LINK = "symbolic link"
    DIRECTORY = "folder"


class EntryKind(str, Enum):
    FILE = "file"
    SYMLINK = "symlink"
    DIRECTORY = "directory"


@dataclass(frozen=True)
class Observation:
    """What was found at one relative path at one moment.

    ``present`` with a ``sha256`` is a successful read. ``error`` means the path
    could not be verified; it must never be treated as a successful check.
    """

    rel_path: str
    present: bool
    kind: EntryKind = EntryKind.FILE
    sha256: str | None = None
    size: int | None = None
    mtime_ns: int | None = None
    ctime_ns: int | None = None
    inode: int | None = None
    executable: bool = False
    magic: bytes = b""
    error: str | None = None
    unstable: bool = False


@dataclass(frozen=True)
class Folder:
    id: int
    path: str
    name: str
    importance: Level
    enabled: bool
    added_at: str
    removed_at: str | None = None


@dataclass(frozen=True)
class Snapshot:
    id: int
    folder_id: int
    created_at: str
    file_count: int
    total_bytes: int
    error_count: int
    ignore_patterns: tuple[str, ...]
    is_active: bool


@dataclass(frozen=True)
class FileRecord:
    rel_path: str
    size: int | None
    sha256: str | None
    mtime_ns: int | None
    ctime_ns: int | None
    inode: int | None
    kind: EntryKind
    extension: str = ""
    category: Category = Category.OTHER
    executable: bool = False
    error: str | None = None


@dataclass(frozen=True)
class Event:
    folder_id: int
    snapshot_id: int | None
    detected_at: str
    event_type: EventType
    rel_path: str
    priority: Level
    folder_importance: Level
    category: Category
    assessment: str
    priority_reason: str
    explanation: str
    why_it_matters: str
    next_steps: str
    source: str
    old_rel_path: str | None = None
    baseline_sha256: str | None = None
    previous_sha256: str | None = None
    current_sha256: str | None = None
    size_before: int | None = None
    size_after: int | None = None
    file_mtime_ns: int | None = None
    error: str | None = None
    id: int | None = None
    folder_path: str = ""
    folder_name: str = ""

    @property
    def filename(self) -> str:
        if self.rel_path == "./":  # the monitored folder itself
            return self.folder_name or "(monitored folder)"
        return self.rel_path.rstrip("/").rsplit("/", 1)[-1]


@dataclass(frozen=True)
class ScanRecord:
    id: int
    folder_id: int
    folder_name: str
    kind: str
    started_at: str
    finished_at: str
    status: str
    files_checked: int
    differences: int
    events_recorded: int
    errors: int
    message: str


@dataclass(frozen=True)
class Differences:
    """Current known state of a folder compared with its active baseline."""

    added: int = 0
    changed: int = 0
    missing: int = 0
    unverified: int = 0

    @property
    def total(self) -> int:
        return self.added + self.changed + self.missing


TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_timestamp(moment: datetime) -> str:
    """Fixed-width UTC text, so that string order equals time order in SQLite."""
    return moment.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


def parse_timestamp(value: str) -> datetime:
    return datetime.strptime(value, TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)
