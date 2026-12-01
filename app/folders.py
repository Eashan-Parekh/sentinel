"""Rules for which folders may be monitored."""

from __future__ import annotations

import os
from pathlib import Path
from threading import Event as CancelEvent

from .config import Settings
from .database import Database
from .integrity import walk_folder
from .models import Folder, Level, to_timestamp, utc_now


class FolderRejected(Exception):
    pass


def _contains(outer: Path, inner: Path) -> bool:
    """True if ``inner`` is ``outer`` or lies inside it (case-insensitive safe)."""
    for candidate in (inner, *inner.parents):
        if candidate == outer:
            return True
        try:
            if os.path.samefile(candidate, outer):
                return True
        except OSError:
            continue
    return False


def validate_folder(db: Database, path: str | os.PathLike) -> Path:
    """Return the real path of an acceptable folder or raise FolderRejected."""
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise FolderRejected(f"The folder cannot be opened: {path}") from error
    if not resolved.is_dir():
        raise FolderRejected("Choose a folder, not a file.")

    home = Path.home().resolve()
    too_broad = [home, *home.parents, Path("/System"), Path("/Library"), Path("/Volumes")]
    if resolved in too_broad:
        raise FolderRejected(
            f"{resolved} is too broad to monitor reliably. Choose a specific folder "
            "inside it."
        )
    data = db.path.parent.resolve()
    if _contains(resolved, data) or _contains(data, resolved):
        raise FolderRejected(
            "This folder overlaps Sentinel's own database, which changes constantly."
        )
    for folder in db.list_folders():
        existing = Path(folder.path)
        if _contains(existing, resolved):
            raise FolderRejected(f"This folder is already covered by “{folder.path}”.")
        if _contains(resolved, existing):
            raise FolderRejected(
                f"This folder contains “{folder.path}”, which is already monitored. "
                "Remove that one first."
            )
    try:
        with os.scandir(resolved):
            pass
    except PermissionError as error:
        raise FolderRejected(
            "Sentinel does not have permission to read this folder. Check System "
            "Settings > Privacy & Security > Files and Folders."
        ) from error
    except OSError as error:
        raise FolderRejected(f"The folder cannot be read: {error.strerror}") from error
    return resolved


def add_folder(
    db: Database,
    path: str | os.PathLike,
    importance: Level,
    settings: Settings,
    *,
    cancel: CancelEvent | None = None,
    clock=utc_now,
) -> Folder:
    resolved = validate_folder(db, path)
    # Stops early on huge trees, before any hashing happens.
    walk_folder(
        resolved,
        settings.ignore_patterns,
        cancel=cancel,
        max_files=settings.max_files,
        max_bytes=settings.max_total_bytes,
    )
    return db.insert_folder(
        str(resolved), resolved.name or str(resolved), importance, to_timestamp(clock())
    )
