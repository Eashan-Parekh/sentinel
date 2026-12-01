"""Priority rules and the explanations attached to events."""

from __future__ import annotations

import pytest

from app.explanations import Facts, explain
from app.models import Category, EntryKind, EventType, Level
from app.risk import (
    ASSESS_CHANGE,
    ASSESS_INCOMPLETE,
    ASSESS_NOTEWORTHY,
    assess,
    classify_file,
)


@pytest.mark.parametrize(
    "path, kwargs, category",
    [
        ("tool.dylib", {}, Category.EXECUTABLE),
        ("bin/tool", {"executable": True}, Category.EXECUTABLE),
        ("bin/tool", {"magic": b"\xcf\xfa\xed\xfe"}, Category.EXECUTABLE),
        ("My.app/Contents/MacOS/My", {}, Category.EXECUTABLE),
        ("run.sh", {"executable": True}, Category.SCRIPT),
        ("run", {"magic": b"#!/b", "executable": True}, Category.SCRIPT),
        ("settings.yaml", {}, Category.CONFIG),
        (".zshrc", {}, Category.CONFIG),
        (".ssh/anything", {}, Category.CONFIG),
        ("notes.pdf", {}, Category.DOCUMENT),
        ("mystery.xyz", {}, Category.OTHER),
        ("x", {"kind": EntryKind.SYMLINK}, Category.LINK),
    ],
)
def test_classification(path, kwargs, category):
    assert classify_file(path, **kwargs).category is category


@pytest.mark.parametrize(
    "path, importance, expected",
    [
        ("notes.txt", Level.LOW, Level.LOW),
        ("notes.txt", Level.MEDIUM, Level.MEDIUM),
        ("notes.txt", Level.HIGH, Level.HIGH),
        ("app.exe", Level.LOW, Level.HIGH),
        (".zshrc", Level.LOW, Level.HIGH),
        (".env", Level.LOW, Level.HIGH),
        ("deploy.sh", Level.LOW, Level.MEDIUM),
        ("config.toml", Level.LOW, Level.MEDIUM),
        ("deploy.sh", Level.HIGH, Level.HIGH),
    ],
)
def test_priority_is_the_higher_of_folder_and_file_type(path, importance, expected):
    result = assess(EventType.MODIFIED, importance, classify_file(path))
    assert result.priority is expected
    assert result.reason.startswith(expected.label)
    assert importance.value in result.reason


def test_rename_uses_the_more_sensitive_name():
    result = assess(
        EventType.RENAMED,
        Level.LOW,
        classify_file("photo.jpg"),
        classify_file("photo.exe"),
    )
    assert result.priority is Level.HIGH and result.category is Category.EXECUTABLE


def test_assessment_labels_never_claim_malware():
    document, program = classify_file("a.txt"), classify_file("a.exe")
    assert assess(EventType.MODIFIED, Level.LOW, document).assessment == ASSESS_CHANGE
    assert (
        assess(EventType.MODIFIED, Level.LOW, program).assessment == ASSESS_NOTEWORTHY
    )
    assert (
        assess(EventType.CHECK_FAILED, Level.LOW, program).assessment
        == ASSESS_INCOMPLETE
    )
    assert assess(EventType.RESTORED, Level.HIGH, program).priority is Level.LOW


def text_for(event_type, category=Category.DOCUMENT, **facts):
    result = explain(Facts(event_type, category, "x", **facts))
    return result.what, f"{result.what} {result.why} {result.next_steps}"


def test_modified_explanation():
    what, _ = text_for(EventType.MODIFIED, in_baseline=True, baseline_hash_known=True)
    assert what == (
        "The SHA-256 hash of this file differs from the trusted baseline. Its contents "
        "have changed since the snapshot was created."
    )


def test_created_and_deleted_explanations():
    assert "not present in the trusted baseline" in text_for(EventType.CREATED)[0]
    what, _ = text_for(EventType.DELETED, in_baseline=True)
    assert "present in the trusted baseline but is no longer present" in what
    what, _ = text_for(EventType.DELETED, in_baseline=False)
    assert "appeared after the baseline" in what


def test_no_baseline_comparison_is_claimed_without_a_baseline_hash():
    what, _ = text_for(EventType.MODIFIED, in_baseline=True, baseline_hash_known=False)
    assert "cannot be compared" in what
    what, _ = text_for(EventType.MODIFIED, in_baseline=False)
    assert "not part of the trusted baseline" in what


def test_executable_explanation():
    what, full = text_for(
        EventType.MODIFIED,
        Category.EXECUTABLE,
        in_baseline=True,
        baseline_hash_known=True,
    )
    assert "executable file" in what
    assert "where the file came from" in full


@pytest.mark.parametrize("event_type", list(EventType))
@pytest.mark.parametrize("category", list(Category))
def test_every_combination_is_explained_without_unsupported_claims(
    event_type, category
):
    result = explain(
        Facts(event_type, category, "x", "y", error="Permission denied")
    )
    for text in (result.what, result.why, result.next_steps):
        assert text.strip()
        lowered = text.lower()
        for claim in ("malware", "virus", "malicious", "infected", "attack"):
            assert claim not in lowered


def test_events_store_explanations_from_their_own_data(ws):
    ws.write("old name.txt", "content")
    ws.baseline(Level.HIGH)
    (ws.root / "old name.txt").rename(ws.root / "new name.txt")
    event = ws.scan().events[0]
    assert "old name.txt" in event.explanation and "new name.txt" in event.explanation
    assert event.priority is Level.HIGH
    assert event.folder_importance is Level.HIGH
    assert event.priority_reason


def test_replacing_a_program_with_text_stays_high(ws):
    ws.write("tool", b"\xcf\xfa\xed\xfe binary", 0o755)
    ws.baseline(Level.LOW)
    path = ws.write("tool", "plain text now")
    path.chmod(0o644)
    event = ws.scan().events[0]
    assert event.priority is Level.HIGH
