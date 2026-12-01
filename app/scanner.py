"""Baselines, integrity scans and change detection.

Manual scans and real-time monitoring share :func:`reconcile`. It compares fresh
observations with what Sentinel last saw (``file_state``), records an event for
each real difference, and classifies it against the trusted baseline. Because the
state is updated in the same transaction, the same change is never recorded twice.
"""

from __future__ import annotations

import stat
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from threading import Event as CancelEvent
from typing import Callable, Iterable

from .config import Settings
from .database import Database
from .explanations import Facts, explain
from .integrity import (
    Cancelled,
    FolderReader,
    FolderTooLarge,
    FolderUnavailable,
    check_cancelled,
    is_ignored,
    open_root,
    walk_folder,
)
from .models import (
    Category,
    EntryKind,
    Event,
    EventType,
    FileRecord,
    Folder,
    Observation,
    Snapshot,
    to_timestamp,
    utc_now,
)
from .risk import FileTraits, assess, classify_file

Progress = Callable[[int, int, str], None]  # done, total, current path
Clock = Callable[[], object]
UNSTABLE_RETRIES = 2


class BaselineExists(Exception):
    """Refusing to replace a trusted baseline without explicit confirmation."""


class NoBaseline(Exception):
    pass


class FolderRemoved(Exception):
    pass


@dataclass(frozen=True)
class ScanResult:
    status: str  # completed | incomplete | failed
    files_checked: int
    events: list[Event]
    differences: int
    unverified: int
    message: str = ""


# -- helpers ---------------------------------------------------------------


def _directory_key(directory: str) -> str:
    return f"{directory or '.'}/"


def to_record(observation: Observation) -> FileRecord:
    traits = classify_file(
        observation.rel_path,
        executable=observation.executable,
        magic=observation.magic,
        kind=observation.kind,
    )
    return FileRecord(
        rel_path=observation.rel_path,
        size=observation.size,
        sha256=observation.sha256,
        mtime_ns=observation.mtime_ns,
        ctime_ns=observation.ctime_ns,
        inode=observation.inode,
        kind=observation.kind,
        extension=PurePosixPath(observation.rel_path).suffix.lower(),
        category=traits.category,
        executable=observation.executable,
        error=observation.error,
    )


def _directory_record(directory: str, error: str) -> FileRecord:
    return FileRecord(
        rel_path=_directory_key(directory),
        size=None,
        sha256=None,
        mtime_ns=None,
        ctime_ns=None,
        inode=None,
        kind=EntryKind.DIRECTORY,
        category=Category.DIRECTORY,
        error=error,
    )


def _traits(record: FileRecord) -> FileTraits:
    traits = classify_file(
        record.rel_path, executable=record.executable, kind=record.kind
    )
    if traits.category is not record.category:
        # The earlier read saw the contents (for example a program header).
        return FileTraits(
            record.category,
            why=f"it was identified as {record.category.value} when last read",
        )
    return traits


def _observe_stably(reader: FolderReader, rel_path: str) -> Observation:
    observation = reader.observe(rel_path)
    for _ in range(UNSTABLE_RETRIES):
        if not observation.unstable:
            break
        observation = reader.observe(rel_path)
    return observation


def _require_active(db: Database, folder_id: int) -> Folder:
    folder = db.get_folder(folder_id)
    if folder is None or folder.removed_at is not None:
        raise FolderRemoved("This folder is no longer monitored.")
    return folder


# -- baseline --------------------------------------------------------------


def create_baseline(
    db: Database,
    folder_id: int,
    settings: Settings,
    *,
    replace_existing: bool = False,
    cancel: CancelEvent | None = None,
    progress: Progress | None = None,
    clock: Clock = utc_now,
) -> Snapshot:
    """Hash every file and store the result as the folder's trusted reference.

    Nothing is stored unless the whole walk finishes, so a cancelled or failed
    attempt leaves any existing baseline untouched.
    """
    folder = _require_active(db, folder_id)
    if db.active_snapshot(folder_id) is not None and not replace_existing:
        raise BaselineExists("This folder already has a baseline.")
    started = to_timestamp(clock())
    patterns = settings.ignore_patterns
    try:
        walk = walk_folder(
            folder.path,
            patterns,
            cancel=cancel,
            max_files=settings.max_files,
            max_bytes=settings.max_total_bytes,
        )
        records: list[FileRecord] = []
        total = len(walk.entries)
        with open_root(folder.path) as root_fd:
            reader = FolderReader(root_fd, cancel, exact_names=False)
            for index, rel_path in enumerate(sorted(walk.entries), 1):
                check_cancelled(cancel)
                if progress:
                    progress(index, total, rel_path)
                observation = _observe_stably(reader, rel_path)
                if observation.present:
                    records.append(to_record(observation))
        records += [_directory_record(d, e) for d, e in sorted(walk.unreadable.items())]
        with db.transaction():
            _require_active(db, folder_id)
            snapshot = db.save_baseline(
                folder_id, to_timestamp(clock()), records, patterns
            )
            db.insert_scan(
                folder_id,
                "baseline",
                started,
                snapshot.created_at,
                "incomplete" if snapshot.error_count else "completed",
                files_checked=snapshot.file_count,
                errors=snapshot.error_count,
                message=f"{snapshot.error_count} item(s) could not be read"
                if snapshot.error_count
                else "",
            )
        return snapshot
    except (Cancelled, FolderTooLarge, FolderUnavailable) as error:
        status = "cancelled" if isinstance(error, Cancelled) else "failed"
        with db.transaction():
            if db.get_folder(folder_id).removed_at is None:
                db.insert_scan(
                    folder_id,
                    "baseline",
                    started,
                    to_timestamp(clock()),
                    status,
                    message=str(error) or "Cancelled",
                )
        raise


# -- change detection ------------------------------------------------------


def reconcile(
    db: Database,
    folder_id: int,
    observations: dict[str, Observation],
    unreadable: dict[str, str],
    source: str,
    *,
    scopes: Iterable[str] = (),
    clock: Clock = utc_now,
) -> list[Event]:
    """Record the differences between ``observations`` and the last known state.

    ``unreadable`` maps directories that could not be listed to the reason.
    ``scopes`` are directories that were listed in this pass ('' is the whole
    folder); earlier "could not list" notes inside them are cleared if resolved.
    """
    with db.transaction():
        folder = _require_active(db, folder_id)
        snapshot = db.active_snapshot(folder_id)
        if snapshot is None:
            return []
        paths = set(observations) | {_directory_key(d) for d in unreadable}
        state = db.file_state(folder_id, paths)
        baseline = db.baseline_files(snapshot.id, paths)
        recorder = _Recorder(db, folder, snapshot, source, to_timestamp(clock()))

        handled = _record_renames(db, recorder, observations, state, baseline)
        for rel_path in sorted(set(observations) - handled):
            _record_one(
                db,
                recorder,
                observations[rel_path],
                state.get(rel_path),
                baseline.get(rel_path),
            )

        for directory, error in sorted(unreadable.items()):
            key = _directory_key(directory)
            known = state.get(key)
            if known is None or known.error != error:
                recorder.add(
                    EventType.CHECK_FAILED,
                    key,
                    [FileTraits(Category.DIRECTORY)],
                    error=error,
                )
                db.put_state(folder_id, _directory_record(directory, error))

        resolved = {_directory_key(d) for d in unreadable}
        for scope in scopes:
            keys = db.state_paths_under(folder_id, scope)
            if scope:
                keys.append(_directory_key(scope))
            for key in keys:
                if key.endswith("/") and key not in resolved:
                    db.delete_state(folder_id, key)
        return recorder.events


class _Recorder:
    def __init__(
        self,
        db: Database,
        folder: Folder,
        snapshot: Snapshot,
        source: str,
        now: str,
    ) -> None:
        self.db = db
        self.folder = folder
        self.snapshot = snapshot
        self.source = source
        self.now = now
        self.events: list[Event] = []

    def add(
        self,
        event_type: EventType,
        rel_path: str,
        traits: list[FileTraits],
        *,
        old_rel_path: str | None = None,
        base: FileRecord | None = None,
        before: FileRecord | None = None,
        after: Observation | None = None,
        error: str | None = None,
    ) -> None:
        rating = assess(event_type, self.folder.importance, *traits)
        text = explain(
            Facts(
                event_type,
                rating.category,
                rel_path,
                old_rel_path,
                in_baseline=base is not None,
                baseline_hash_known=bool(base and base.sha256),
                was_missing=before is None,
                error=error,
            )
        )
        event = Event(
            folder_id=self.folder.id,
            snapshot_id=self.snapshot.id,
            detected_at=self.now,
            event_type=event_type,
            rel_path=rel_path,
            old_rel_path=old_rel_path,
            priority=rating.priority,
            folder_importance=self.folder.importance,
            category=rating.category,
            assessment=rating.assessment,
            priority_reason=rating.reason,
            explanation=text.what,
            why_it_matters=text.why,
            next_steps=text.next_steps,
            source=self.source,
            baseline_sha256=base.sha256 if base else None,
            previous_sha256=before.sha256 if before else None,
            current_sha256=after.sha256 if after else None,
            size_before=before.size if before else None,
            size_after=after.size if after and not after.error else None,
            file_mtime_ns=after.mtime_ns if after else None,
            error=error,
            folder_path=self.folder.path,
            folder_name=self.folder.name,
        )
        self.events.append(replace(event, id=self.db.insert_event(event)))


def _record_renames(
    db: Database,
    recorder: _Recorder,
    observations: dict[str, Observation],
    state: dict[str, FileRecord],
    baseline: dict[str, FileRecord],
) -> set[str]:
    """Pair files that vanished with identical files that appeared.

    A pair is accepted only when it is unambiguous: the same file system identity
    (inode) and content, or exactly one candidate on each side with identical,
    non-empty content.
    """
    gone: dict[tuple, list[str]] = defaultdict(list)
    new: dict[tuple, list[str]] = defaultdict(list)
    for rel_path, seen in observations.items():
        known = state.get(rel_path)
        if not seen.present and known is not None and known.sha256:
            gone[(known.sha256, known.kind)].append(rel_path)
        elif seen.present and known is None and seen.sha256 and not seen.error:
            new[(seen.sha256, seen.kind)].append(rel_path)

    pairs: list[tuple[str, str]] = []
    for key in sorted(set(gone) & set(new), key=lambda k: (k[0], k[1].value)):
        old_paths, new_paths = sorted(gone[key]), sorted(new[key])
        for old in list(old_paths):
            inode = state[old].inode
            matches = [n for n in new_paths if observations[n].inode == inode]
            sources = [o for o in old_paths if state[o].inode == inode]
            if inode is not None and len(matches) == 1 and len(sources) == 1:
                pairs.append((old, matches[0]))
                old_paths.remove(old)
                new_paths.remove(matches[0])
        if len(old_paths) == 1 and len(new_paths) == 1 and state[old_paths[0]].size:
            pairs.append((old_paths[0], new_paths[0]))

    handled: set[str] = set()
    for old, target in pairs:
        before, seen = state[old], observations[target]
        record = to_record(seen)
        recorder.add(
            EventType.RENAMED,
            target,
            [_traits(before), _traits(record)],
            old_rel_path=old,
            base=baseline.get(old),
            before=before,
            after=seen,
        )
        db.delete_state(recorder.folder.id, old)
        db.put_state(recorder.folder.id, record)
        handled |= {old, target}
    return handled


def _record_one(
    db: Database,
    recorder: _Recorder,
    seen: Observation,
    known: FileRecord | None,
    base: FileRecord | None,
) -> None:
    folder_id = recorder.folder.id
    rel_path = seen.rel_path

    if not seen.present:
        if known is not None:
            recorder.add(
                EventType.DELETED, rel_path, [_traits(known)], base=base, before=known
            )
            db.delete_state(folder_id, rel_path)
        return

    record = to_record(seen)

    if seen.error:
        if known is not None and known.error == seen.error:
            return
        recorder.add(
            EventType.CHECK_FAILED,
            rel_path,
            [_traits(known or record)],
            base=base,
            before=known,
            after=seen,
            error=seen.error,
        )
        # Keep the last successfully read contents; only note the failure.
        kept = replace(known, error=seen.error) if known else record
        db.put_state(folder_id, kept)
        return

    if known is not None and known.sha256 == seen.sha256 and known.kind == seen.kind:
        if known != record:
            # Contents are unchanged; refresh metadata and clear any old error.
            db.put_state(folder_id, replace(record, category=known.category))
        return

    matches_baseline = (
        base is not None and base.sha256 == seen.sha256 and base.kind == seen.kind
    )
    never_read = known is not None and known.sha256 is None
    if never_read and base is None:
        event_type = EventType.CREATED
    elif never_read and (matches_baseline or not base.sha256):
        event_type = None
    elif matches_baseline:
        event_type = EventType.RESTORED
    elif base is None and known is None:
        event_type = EventType.CREATED
    else:
        event_type = EventType.MODIFIED

    if event_type is not None:
        traits = [_traits(record)]
        if known is not None:
            traits.append(_traits(known))
        elif base is not None:
            traits.append(_traits(base))
        recorder.add(
            event_type, rel_path, traits, base=base, before=known, after=seen
        )
    db.put_state(folder_id, record)


# -- manual and real-time checks -------------------------------------------


def report_unavailable(
    db: Database, folder_id: int, error: str, source: str, clock: Clock = utc_now
) -> list[Event]:
    """The folder cannot be opened. Say so once; never report its files as deleted."""
    return reconcile(db, folder_id, {}, {"": error}, source, clock=clock)


def scan_folder(
    db: Database,
    folder_id: int,
    settings: Settings,
    *,
    source: str = "scan",
    cancel: CancelEvent | None = None,
    progress: Progress | None = None,
    clock: Clock = utc_now,
) -> ScanResult:
    """Compare everything currently in a folder with its baseline."""
    folder = _require_active(db, folder_id)
    snapshot = db.active_snapshot(folder_id)
    if snapshot is None:
        raise NoBaseline("Create a baseline before running an integrity scan.")
    started = to_timestamp(clock())

    def finish(status: str, checked: int, events: list[Event], message: str):
        with db.transaction():
            _require_active(db, folder_id)
            found = db.differences(folder_id)
            db.insert_scan(
                folder_id,
                source,
                started,
                to_timestamp(clock()),
                status,
                files_checked=checked,
                differences=found.total,
                events_recorded=len(events),
                errors=found.unverified,
                message=message,
            )
        return ScanResult(
            status, checked, events, found.total, found.unverified, message
        )

    try:
        walk = walk_folder(folder.path, snapshot.ignore_patterns, cancel=cancel)
        known = db.file_state(folder_id)
        observations: dict[str, Observation] = {}
        total = len(walk.entries)
        with open_root(folder.path) as root_fd:
            walked = FolderReader(root_fd, cancel, exact_names=False)
            for index, rel_path in enumerate(sorted(walk.entries), 1):
                check_cancelled(cancel)
                if progress:
                    progress(index, total, rel_path)
                observation = None
                if settings.reuse_unchanged_hashes:
                    observation = _reuse(known.get(rel_path), walk.entries[rel_path])
                observations[rel_path] = observation or _observe_stably(
                    walked, rel_path
                )
            checked = sum(
                o.present and o.error is None for o in observations.values()
            )
            # Anything known but not listed: confirm it is really gone.
            reader = FolderReader(root_fd, cancel)
            for rel_path, record in known.items():
                if (
                    rel_path in observations
                    or record.kind is EntryKind.DIRECTORY
                    or is_ignored(rel_path, snapshot.ignore_patterns)
                    or _is_under(rel_path, walk.unreadable)
                ):
                    continue
                check_cancelled(cancel)
                observations[rel_path] = _observe_stably(reader, rel_path)
        events = reconcile(
            db,
            folder_id,
            observations,
            walk.unreadable,
            source,
            scopes=[""],
            clock=clock,
        )
    except Cancelled:
        finish("cancelled", 0, [], "Cancelled before completion")
        raise
    except FolderUnavailable as error:
        events = report_unavailable(db, folder_id, str(error), source, clock)
        return finish("failed", 0, events, f"Folder unavailable: {error}")

    problems = db.differences(folder_id).unverified
    message = f"{problems} item(s) could not be verified" if problems else ""
    return finish("incomplete" if problems else "completed", checked, events, message)


def _is_under(rel_path: str, directories: dict[str, str]) -> bool:
    return any(rel_path.startswith(f"{directory}/") for directory in directories)


def _reuse(record: FileRecord | None, info) -> Observation | None:
    """Skip re-hashing a file whose identity, size and change times all match."""
    if (
        record is None
        or record.error
        or not record.sha256
        or record.kind is not EntryKind.FILE
        or not stat.S_ISREG(info.st_mode)
        or (record.inode, record.size, record.mtime_ns, record.ctime_ns)
        != (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    ):
        return None
    return Observation(
        record.rel_path,
        present=True,
        sha256=record.sha256,
        size=record.size,
        mtime_ns=record.mtime_ns,
        ctime_ns=record.ctime_ns,
        inode=record.inode,
        executable=bool(info.st_mode & 0o111),
        magic=b"",
    )


def check_paths(
    db: Database,
    folder_id: int,
    files: Iterable[str],
    directories: Iterable[str] = (),
    *,
    source: str = "realtime",
    cancel: CancelEvent | None = None,
    clock: Clock = utc_now,
) -> tuple[list[Event], set[str]]:
    """Verify specific paths. Returns (events, paths still being written).

    Used for real-time notifications, which only say *where* to look; what
    happened is decided from the files themselves.
    """
    folder = _require_active(db, folder_id)
    snapshot = db.active_snapshot(folder_id)
    if snapshot is None:
        return [], set()
    patterns = snapshot.ignore_patterns
    directories = {d for d in directories if not (d and is_ignored(d, patterns))}
    candidates = set(files)
    unreadable: dict[str, str] = {}
    try:
        for directory in directories:
            candidates.update(db.state_paths_under(folder_id, directory))
            walk = walk_folder(folder.path, patterns, start=directory, cancel=cancel)
            candidates.update(walk.entries)
            unreadable.update(walk.unreadable)
        observations: dict[str, Observation] = {}
        unstable: set[str] = set()
        with open_root(folder.path) as root_fd:
            reader = FolderReader(root_fd, cancel)
            for rel_path in sorted(candidates):
                check_cancelled(cancel)
                if (
                    not rel_path
                    or rel_path.endswith("/")
                    or is_ignored(rel_path, patterns)
                    or _is_under(rel_path, unreadable)
                ):
                    continue
                observation = reader.observe(rel_path)
                if observation.unstable:
                    unstable.add(rel_path)
                else:
                    observations[rel_path] = observation
    except FolderUnavailable as error:
        return report_unavailable(db, folder_id, str(error), source, clock), set()
    events = reconcile(
        db,
        folder_id,
        observations,
        unreadable,
        source,
        scopes=directories,
        clock=clock,
    )
    return events, unstable
