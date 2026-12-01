"""CSV and JSON security reports.

JSON layout (``report.format_version`` 1)::

    report   - when and by what the file was made, filters used, disclaimer
    summary  - event totals by priority and type
    folders  - monitored folders with baseline, current differences and last check
    events   - detected changes, newest first

CSV is one table. ``record_type`` is ``folder`` (one row per folder, describing
its baseline) or ``event`` (one row per detected change). Columns that do not
apply to a row are empty. Text that a spreadsheet could run as a formula is
prefixed with an apostrophe.
"""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .database import Database, EventFilter
from .explanations import NOT_A_VERDICT
from .folders import _contains
from .models import Event, to_timestamp, utc_now

FORMAT_VERSION = 1

CSV_COLUMNS = (
    "record_type",
    "folder_path",
    "folder_importance",
    "monitoring_enabled",
    "folder_removed_at",
    "baseline_created_at",
    "baseline_file_count",
    "baseline_unreadable_count",
    "event_id",
    "detected_at",
    "event_type",
    "priority",
    "assessment",
    "filename",
    "relative_path",
    "previous_path",
    "explanation",
    "why_it_matters",
    "next_steps",
    "priority_reason",
    "baseline_sha256",
    "current_sha256",
    "source",
)


class ExportError(Exception):
    pass


def _event_dict(event: Event) -> dict:
    data = asdict(event)
    for key in ("event_type", "priority", "folder_importance", "category"):
        data[key] = data[key].value
    data["filename"] = event.filename
    data["relative_path"] = data.pop("rel_path")
    data["previous_path"] = data.pop("old_rel_path")
    return data


def build_report(
    db: Database, criteria: EventFilter = EventFilter(), clock=utc_now
) -> dict:
    with db.transaction():  # A consistent picture even while monitoring runs.
        events = db.query_events(criteria)
        referenced = {event.folder_id for event in events}
        folders = []
        for folder in db.list_folders(include_removed=True):
            if criteria.folder_id is not None and folder.id != criteria.folder_id:
                continue
            if folder.removed_at and folder.id not in referenced:
                continue
            snapshot = db.active_snapshot(folder.id)
            scans = db.list_scans(limit=1, folder_id=folder.id)
            folders.append(
                {
                    "id": folder.id,
                    "name": folder.name,
                    "path": folder.path,
                    "importance": folder.importance.value,
                    "monitoring_enabled": folder.enabled and not folder.removed_at,
                    "added_at": folder.added_at,
                    "removed_at": folder.removed_at,
                    "baseline": None
                    if snapshot is None
                    else {
                        "created_at": snapshot.created_at,
                        "file_count": snapshot.file_count,
                        "total_bytes": snapshot.total_bytes,
                        "unreadable_count": snapshot.error_count,
                        "hash_algorithm": "SHA-256",
                    },
                    "current_differences": None
                    if snapshot is None or folder.removed_at
                    else asdict(db.differences(folder.id)),
                    "last_check": asdict(scans[0]) if scans else None,
                }
            )

    by_priority = {level: 0 for level in ("high", "medium", "low")}
    by_type: dict[str, int] = {}
    for event in events:
        by_priority[event.priority.value] += 1
        by_type[event.event_type.value] = by_type.get(event.event_type.value, 0) + 1
    return {
        "report": {
            "format": "sentinel-report",
            "format_version": FORMAT_VERSION,
            "application_version": __version__,
            "generated_at": to_timestamp(clock()),
            "timestamps": "UTC",
            "filters": {
                "folder_id": criteria.folder_id,
                "priority": criteria.priority.value if criteria.priority else None,
                "event_type": criteria.event_type.value
                if criteria.event_type
                else None,
                "since": criteria.since,
                "until": criteria.until,
                "search": criteria.search or None,
            },
            "disclaimer": NOT_A_VERDICT,
        },
        "summary": {
            "total_events": len(events),
            "by_priority": by_priority,
            "by_event_type": by_type,
            "folders": len(folders),
        },
        "folders": folders,
        "events": [_event_dict(event) for event in events],
    }


def spreadsheet_safe(value: object) -> object:
    """File names are untrusted input; stop spreadsheets treating them as formulas."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def render_csv(report: dict) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        buffer, CSV_COLUMNS, restval="", extrasaction="ignore", lineterminator="\r\n"
    )
    writer.writeheader()
    folders = {folder["id"]: folder for folder in report["folders"]}

    def folder_columns(folder: dict) -> dict:
        baseline = folder["baseline"] or {}
        return {
            "folder_path": folder["path"],
            "folder_importance": folder["importance"],
            "monitoring_enabled": "yes" if folder["monitoring_enabled"] else "no",
            "folder_removed_at": folder["removed_at"] or "",
            "baseline_created_at": baseline.get("created_at", ""),
            "baseline_file_count": baseline.get("file_count", ""),
            "baseline_unreadable_count": baseline.get("unreadable_count", ""),
        }

    rows = [
        {"record_type": "folder", **folder_columns(folder)}
        for folder in report["folders"]
    ]
    for event in report["events"]:
        rows.append(
            {
                **folder_columns(folders[event["folder_id"]]),
                **event,
                "record_type": "event",
                "event_id": event["id"],
                # The importance in force when the event was detected.
                "folder_importance": event["folder_importance"],
                "folder_path": event["folder_path"],
            }
        )
    for row in rows:
        writer.writerow(
            {k: spreadsheet_safe("" if v is None else v) for k, v in row.items()}
        )
    return buffer.getvalue()


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def check_destination(db: Database, destination: str | os.PathLike, suffix: str) -> Path:
    """Resolve an export path, refusing places where writing could do harm."""
    path = Path(destination).expanduser()
    if path.suffix.lower() != suffix:
        path = path.with_name(path.name + suffix)
    if path.is_symlink():
        raise ExportError("The destination is a symbolic link. Choose a normal file.")
    try:
        parent = path.parent.resolve(strict=True)
    except OSError as error:
        raise ExportError("The destination folder does not exist.") from error
    target = parent / path.name
    if target.is_dir():
        raise ExportError("The destination is a folder.")
    if _contains(db.path.parent.resolve(), parent):
        raise ExportError("Reports cannot be saved inside Sentinel's data folder.")
    for folder in db.list_folders():
        if _contains(Path(folder.path), parent):
            raise ExportError(
                f"“{folder.path}” is monitored, and Sentinel never writes into "
                "monitored folders. Save the report somewhere else."
            )
    return target


def _write_atomically(path: Path, text: str) -> None:
    try:
        handle, temporary = tempfile.mkstemp(
            dir=path.parent, prefix=".sentinel-report-", suffix=".partial"
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    except OSError as error:
        raise ExportError(f"Could not save the report: {error.strerror}") from error


def export_report(
    db: Database,
    destination: str | os.PathLike,
    file_format: str,
    criteria: EventFilter = EventFilter(),
    clock=utc_now,
) -> Path:
    renderers = {"csv": render_csv, "json": render_json}
    if file_format not in renderers:
        raise ValueError(f"Unknown report format: {file_format}")
    path = check_destination(db, destination, f".{file_format}")
    # File names with undecodable bytes are kept visible rather than failing.
    text = renderers[file_format](build_report(db, criteria, clock))
    _write_atomically(path, text.encode("utf-8", "replace").decode("utf-8"))
    return path
