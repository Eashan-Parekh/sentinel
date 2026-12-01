"""CSV and JSON export."""

from __future__ import annotations

import csv
import json

import pytest

from app.database import EventFilter
from app.models import Level
from app.reports import CSV_COLUMNS, ExportError, export_report, spreadsheet_safe


@pytest.fixture
def changed(ws):
    ws.write("notes.txt", "one")
    ws.write("run.sh", "#!/bin/sh\n")
    ws.baseline(Level.LOW)
    ws.write("notes.txt", "two")
    (ws.root / "run.sh").unlink()
    ws.write("=HYPERLINK(1).txt", "formula-like name")
    ws.write("unicode é, \"quoted\".txt", "x")
    ws.scan()
    (ws.base / "out").mkdir()
    return ws


def test_csv_export(changed):
    path = export_report(
        changed.db, changed.base / "out" / "report.csv", "csv", clock=changed.clock
    )
    with path.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))

    assert list(rows[0]) == list(CSV_COLUMNS)
    folder_rows = [r for r in rows if r["record_type"] == "folder"]
    events = [r for r in rows if r["record_type"] == "event"]
    assert len(folder_rows) == 1 and len(events) == 4
    assert folder_rows[0]["folder_path"] == str(changed.root.resolve())
    assert folder_rows[0]["baseline_file_count"] == "2"
    assert folder_rows[0]["baseline_created_at"]
    by_path = {r["relative_path"]: r for r in events}
    assert by_path["notes.txt"]["event_type"] == "modified"
    assert by_path["notes.txt"]["priority"] == "low"
    assert by_path["run.sh"]["priority"] == "medium"
    for row in events:
        assert row["detected_at"] and row["explanation"] and row["priority_reason"]
    assert "'=HYPERLINK(1).txt" in by_path  # neutralised for spreadsheets
    assert "unicode é, \"quoted\".txt" in by_path


def test_json_export(changed):
    path = export_report(
        changed.db, changed.base / "out" / "report", "json", clock=changed.clock
    )
    assert path.name == "report.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["report"]["format"] == "sentinel-report"
    assert report["report"]["format_version"] == 1
    assert "not evidence of malware" in report["report"]["disclaimer"]
    assert report["summary"]["total_events"] == 4
    assert sum(report["summary"]["by_priority"].values()) == 4
    (folder,) = report["folders"]
    assert folder["baseline"]["hash_algorithm"] == "SHA-256"
    assert folder["baseline"]["file_count"] == 2
    assert folder["current_differences"] == {
        "added": 2, "changed": 1, "missing": 1, "unverified": 0,
    }  # fmt: skip
    event = next(e for e in report["events"] if e["relative_path"] == "notes.txt")
    assert event["filename"] == "notes.txt"
    assert event["baseline_sha256"] != event["current_sha256"]
    assert event["explanation"] and event["detected_at"].endswith("Z")
    assert "=HYPERLINK(1).txt" in {e["relative_path"] for e in report["events"]}


def test_filtered_export(changed):
    path = export_report(
        changed.db,
        changed.base / "out" / "f.json",
        "json",
        EventFilter(priority=Level.MEDIUM),
    )
    report = json.loads(path.read_text())
    assert [e["relative_path"] for e in report["events"]] == ["run.sh"]
    assert report["report"]["filters"]["priority"] == "medium"


def test_removed_folder_history_is_still_exported(changed):
    changed.db.remove_folder(changed.folder.id, "2025-02-01T00:00:00.000000Z")
    path = export_report(changed.db, changed.base / "out" / "r.csv", "csv")
    text = path.read_text()
    assert "2025-02-01T00:00:00.000000Z" in text and "notes.txt" in text


def test_never_writes_into_monitored_folders(changed):
    for destination in (
        changed.root / "report.csv",
        changed.root / "notes.csv",
        changed.base / "out" / ".." / "watched" / "r.csv",
    ):
        with pytest.raises(ExportError, match="monitored"):
            export_report(changed.db, destination, "csv")
    (changed.base / "shortcut").symlink_to(changed.root)
    with pytest.raises(ExportError, match="monitored"):
        export_report(changed.db, changed.base / "shortcut" / "r.csv", "csv")


def test_refuses_unsafe_destinations(changed):
    target = changed.base / "victim.txt"
    target.write_text("keep me")
    link = changed.base / "out" / "r.csv"
    link.symlink_to(target)
    with pytest.raises(ExportError, match="symbolic link"):
        export_report(changed.db, link, "csv")
    assert target.read_text() == "keep me"
    with pytest.raises(ExportError, match="data folder"):
        export_report(changed.db, changed.db.path.parent / "x.csv", "csv")
    with pytest.raises(ExportError, match="does not exist"):
        export_report(changed.db, changed.base / "missing" / "x.csv", "csv")
    with pytest.raises(ValueError):
        export_report(changed.db, changed.base / "out" / "x", "xml")


def test_failed_export_leaves_no_partial_file(changed, monkeypatch):
    def fail(*_args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("app.reports.os.replace", fail)
    with pytest.raises(ExportError, match="No space"):
        export_report(changed.db, changed.base / "out" / "r.csv", "csv")
    assert list((changed.base / "out").iterdir()) == []


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@cmd", "\tx"])
def test_formula_prefixes(value):
    assert spreadsheet_safe(value) == "'" + value
    assert spreadsheet_safe(5) == 5
