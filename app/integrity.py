"""Read-only filesystem access: walking folders and hashing files.

Every file is opened relative to a directory descriptor with ``O_NOFOLLOW``, one
path component at a time, so a symbolic link (even one swapped in mid-scan) can
never redirect a read outside the monitored folder. Nothing here writes to,
renames, deletes or executes anything.
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from threading import Event as CancelEvent
from typing import Callable, Iterable, Iterator

from .models import EntryKind, Observation

CHUNK_SIZE = 1024 * 1024
# macOS flag on cloud-only placeholders. Reading one would trigger a download.
SF_DATALESS = 0x40000000

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# O_NONBLOCK stops a pipe swapped in for a file from blocking the open forever.
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class Cancelled(Exception):
    """A long-running operation was asked to stop."""


class FolderUnavailable(Exception):
    """The monitored folder itself cannot be opened."""


class FolderTooLarge(Exception):
    """The folder exceeds the configured file count or size limit."""


def check_cancelled(cancel: CancelEvent | None) -> None:
    if cancel is not None and cancel.is_set():
        raise Cancelled()


def describe_os_error(error: OSError) -> str:
    if isinstance(error, PermissionError):
        return "Permission denied"
    return error.strerror or error.__class__.__name__


def is_ignored(rel_path: str, patterns: Iterable[str]) -> bool:
    """True if any path component, or the whole relative path, matches a pattern."""
    parts = rel_path.split("/")
    for pattern in patterns:
        if "/" in pattern:
            if fnmatch.fnmatchcase(rel_path, pattern):
                return True
        elif any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
    return False


def safe_parts(rel_path: str) -> tuple[str, ...]:
    pure = PurePosixPath(rel_path)
    if pure.is_absolute() or not pure.parts or ".." in pure.parts or "\0" in rel_path:
        raise ValueError(f"Unsafe relative path: {rel_path!r}")
    return pure.parts


@contextmanager
def open_root(root: str | os.PathLike) -> Iterator[int]:
    try:
        fd = os.open(root, _DIR_FLAGS)
    except OSError as error:
        raise FolderUnavailable(describe_os_error(error)) from error
    try:
        yield fd
    finally:
        os.close(fd)


def hash_descriptor(
    fd: int, cancel: CancelEvent | None = None
) -> tuple[str, int, bytes]:
    """Return (sha256 hex, bytes read, first four bytes) of an open file."""
    digest = hashlib.sha256()
    total = 0
    magic = b""
    while True:
        check_cancelled(cancel)
        chunk = os.read(fd, CHUNK_SIZE)
        if not chunk:
            break
        if total < 4:
            magic = (magic + chunk)[:4]
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total, magic


def sha256_file(path: str | os.PathLike, cancel: CancelEvent | None = None) -> str:
    """SHA-256 of one regular file. Refuses to follow a symbolic link."""
    fd = os.open(path, _FILE_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "Not a regular file")
        return hash_descriptor(fd, cancel)[0]
    finally:
        os.close(fd)


def _signature(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class FolderReader:
    """Observes paths inside one monitored folder.

    ``exact_names`` makes lookups case-sensitive on case-insensitive volumes,
    which matters when a real-time event names a path that has since been renamed
    only by letter case.
    """

    def __init__(
        self,
        root_fd: int,
        cancel: CancelEvent | None = None,
        exact_names: bool = True,
    ) -> None:
        self._root_fd = root_fd
        self._cancel = cancel
        self._exact_names = exact_names
        self._listings: dict[str, set[str]] = {}

    def _has_name(self, dir_fd: int, dir_key: str, name: str) -> bool:
        if not self._exact_names:
            return True
        if dir_key not in self._listings:
            try:
                self._listings[dir_key] = set(os.listdir(dir_fd))
            except PermissionError:
                return True  # Traversable but unlistable: let lstat decide.
        return name in self._listings[dir_key]

    @contextmanager
    def _parent(self, parts: tuple[str, ...]) -> Iterator[int | None]:
        """Descriptor of the parent directory, or None if it no longer exists."""
        fd = os.dup(self._root_fd)
        try:
            walked: list[str] = []
            for name in parts[:-1]:
                if not self._has_name(fd, "/".join(walked), name):
                    yield None
                    return
                try:
                    child = os.open(name, _DIR_FLAGS, dir_fd=fd)
                except OSError as error:
                    # Missing, replaced by a file, or replaced by a symlink.
                    if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                        yield None
                        return
                    raise
                os.close(fd)
                fd = child
                walked.append(name)
            if not self._has_name(fd, "/".join(walked), parts[-1]):
                yield None
                return
            yield fd
        finally:
            os.close(fd)

    def observe(self, rel_path: str) -> Observation:
        parts = safe_parts(rel_path)
        absent = Observation(rel_path, present=False)
        try:
            with self._parent(parts) as parent_fd:
                if parent_fd is None:
                    return absent
                return self._observe_entry(rel_path, parts[-1], parent_fd)
        except FileNotFoundError:
            return absent
        except OSError as error:
            return Observation(rel_path, present=True, error=describe_os_error(error))

    def _observe_entry(self, rel_path: str, name: str, parent_fd: int) -> Observation:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            return Observation(rel_path, present=False)
        if stat.S_ISLNK(info.st_mode):
            # Record where the link points; never open the target.
            target = os.fsencode(os.readlink(name, dir_fd=parent_fd))
            return Observation(
                rel_path,
                present=True,
                kind=EntryKind.SYMLINK,
                sha256=hashlib.sha256(target).hexdigest(),
                size=len(target),
                mtime_ns=info.st_mtime_ns,
                ctime_ns=info.st_ctime_ns,
                inode=info.st_ino,
            )

        def failed(message: str, unstable: bool = False) -> Observation:
            return Observation(
                rel_path,
                present=True,
                size=info.st_size,
                mtime_ns=info.st_mtime_ns,
                inode=info.st_ino,
                error=message,
                unstable=unstable,
            )

        if not stat.S_ISREG(info.st_mode):
            return failed("Not a regular file")
        if getattr(info, "st_flags", 0) & SF_DATALESS:
            return failed("Stored only in the cloud; not downloaded")
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            raise
        except OSError as error:
            return failed(describe_os_error(error))
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return failed("Not a regular file")
            digest, length, magic = hash_descriptor(fd, self._cancel)
            after = os.fstat(fd)
        except OSError as error:
            return failed(describe_os_error(error))
        finally:
            os.close(fd)
        # The path must still name the same, unchanged file we just read.
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (
            _signature(before) != _signature(after)
            or _signature(after) != _signature(current)
            or length != after.st_size
        ):
            return failed("File kept changing while it was being read", unstable=True)
        return Observation(
            rel_path,
            present=True,
            sha256=digest,
            size=length,
            mtime_ns=after.st_mtime_ns,
            ctime_ns=after.st_ctime_ns,
            inode=after.st_ino,
            executable=bool(after.st_mode & 0o111),
            magic=magic,
        )


@dataclass
class WalkResult:
    # relative path -> lstat result for every file and symlink found
    entries: dict[str, os.stat_result] = field(default_factory=dict)
    # relative directory ("." for the root) -> why it could not be listed
    unreadable: dict[str, str] = field(default_factory=dict)
    total_bytes: int = 0


def walk_folder(
    root: str | os.PathLike,
    ignore_patterns: Iterable[str] = (),
    *,
    start: str = "",
    cancel: CancelEvent | None = None,
    max_files: int | None = None,
    max_bytes: int | None = None,
    progress: Callable[[int], None] | None = None,
) -> WalkResult:
    """List files and symlinks below ``root`` without following any links.

    ``start`` restricts the walk to one subdirectory (relative, '/'-separated).
    """
    patterns = tuple(ignore_patterns)
    result = WalkResult()
    root = Path(root)
    with open_root(root) as root_fd:
        if start:
            safe_parts(start)
        pending = [start]
        while pending:
            check_cancelled(cancel)
            rel_dir = pending.pop()
            try:
                fd = _open_relative_dir(root_fd, rel_dir)
                if fd is None:
                    continue
                try:
                    with os.scandir(fd) as listing:
                        children = []
                        for entry in listing:
                            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                            if is_ignored(rel, patterns):
                                continue
                            try:
                                children.append((rel, entry.stat(follow_symlinks=False)))
                            except FileNotFoundError:
                                continue
                finally:
                    os.close(fd)
            except OSError as error:
                if not rel_dir:
                    raise FolderUnavailable(describe_os_error(error)) from error
                result.unreadable[rel_dir] = describe_os_error(error)
                continue
            for rel, info in children:
                if stat.S_ISDIR(info.st_mode):
                    pending.append(rel)
                elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    result.entries[rel] = info
                    result.total_bytes += info.st_size
                if max_files is not None and len(result.entries) > max_files:
                    raise FolderTooLarge(
                        f"More than {max_files:,} files. Choose a smaller folder or "
                        "raise the limit in Settings."
                    )
                if max_bytes is not None and result.total_bytes > max_bytes:
                    raise FolderTooLarge(
                        f"More than {max_bytes / 1024**3:.1f} GB of files. Choose a "
                        "smaller folder or raise the limit in Settings."
                    )
            if progress:
                progress(len(result.entries))
    return result


def _open_relative_dir(root_fd: int, rel_dir: str) -> int | None:
    """Open a directory below the root without following links; None if gone."""
    fd = os.dup(root_fd)
    try:
        for name in rel_dir.split("/") if rel_dir else ():
            child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    except OSError as error:
        os.close(fd)
        if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return None
        raise
    return fd
