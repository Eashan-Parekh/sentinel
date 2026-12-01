"""Hashing, safe file access, baselines and comparison against them."""

from __future__ import annotations

import hashlib
import os
import shutil
import threading

import pytest

from app import integrity, scanner
from app.integrity import (
    Cancelled,
    FolderReader,
    FolderTooLarge,
    FolderUnavailable,
    is_ignored,
    open_root,
    sha256_file,
    walk_folder,
)
from app.models import EntryKind, EventType
from conftest import summary


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def observe(root, rel_path):
    with open_root(root) as fd:
        return FolderReader(fd).observe(rel_path)


# -- hashing ---------------------------------------------------------------


@pytest.mark.parametrize(
    "data", [b"", b"abc", os.urandom(integrity.CHUNK_SIZE * 2 + 17)]
)
def test_sha256_matches_hashlib(tmp_path, data):
    path = tmp_path / "f"
    path.write_bytes(data)
    assert sha256_file(path) == sha(data)


def test_sha256_known_vector(tmp_path):
    (tmp_path / "f").write_bytes(b"abc")
    assert sha256_file(tmp_path / "f") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_refuses_symlinks_and_missing_files(tmp_path):
    (tmp_path / "real").write_text("x")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        sha256_file(tmp_path / "link")
    with pytest.raises(FileNotFoundError):
        sha256_file(tmp_path / "absent")


def test_named_pipe_is_reported_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    result = observe(tmp_path, "pipe")
    assert result.error == "Not a regular file" and result.sha256 is None


def test_hashing_can_be_cancelled(tmp_path):
    (tmp_path / "f").write_bytes(b"x" * 10)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(Cancelled):
        sha256_file(tmp_path / "f", cancel)


def test_file_changing_during_read_is_not_a_successful_check(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"first")
    original = integrity.hash_descriptor

    def modify_while_reading(fd, cancel=None):
        result = original(fd, cancel)
        with path.open("ab") as stream:
            stream.write(b" more")
        return result

    monkeypatch.setattr(integrity, "hash_descriptor", modify_while_reading)
    result = observe(tmp_path, "f")
    assert result.unstable and result.error and result.sha256 is None


def test_file_disappearing_during_read_is_reported_absent(tmp_path, monkeypatch):
    path = tmp_path / "f"
    path.write_bytes(b"data")
    original = integrity.hash_descriptor

    def delete_while_reading(fd, cancel=None):
        path.unlink()
        return original(fd, cancel)

    monkeypatch.setattr(integrity, "hash_descriptor", delete_while_reading)
    assert observe(tmp_path, "f").present is False


# -- containment -----------------------------------------------------------


@pytest.mark.parametrize("bad", ["../x", "/etc/hosts", "a/../../x", "", "a\0b"])
def test_unsafe_relative_paths_are_rejected(tmp_path, bad):
    with pytest.raises(ValueError):
        observe(tmp_path, bad)


def test_symlinks_are_never_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("secret")
    root = tmp_path / "root"
    root.mkdir()
    (root / "file_link").symlink_to(outside / "secret")
    (root / "dir_link").symlink_to(outside)

    walk = walk_folder(root)
    assert sorted(walk.entries) == ["dir_link", "file_link"]

    link = observe(root, "file_link")
    assert link.kind is EntryKind.SYMLINK
    assert link.sha256 == sha(os.fsencode(outside / "secret"))  # the target's name
    # Reaching through a linked directory is treated as "not in this folder".
    assert observe(root, "dir_link/secret").present is False


def test_root_replaced_by_symlink_is_unavailable(tmp_path):
    (tmp_path / "other").mkdir()
    (tmp_path / "root").symlink_to(tmp_path / "other")
    with pytest.raises(FolderUnavailable):
        walk_folder(tmp_path / "root")


def test_case_only_rename_is_seen_on_case_insensitive_volumes(tmp_path):
    (tmp_path / "Name.txt").write_text("x")
    assert observe(tmp_path, "Name.txt").present
    assert observe(tmp_path, "name.txt").present is False


def test_walk_limits(tmp_path):
    for index in range(5):
        (tmp_path / f"{index}").write_bytes(b"12345678")
    with pytest.raises(FolderTooLarge):
        walk_folder(tmp_path, max_files=4)
    with pytest.raises(FolderTooLarge):
        walk_folder(tmp_path, max_bytes=39)
    assert len(walk_folder(tmp_path, max_files=5, max_bytes=40).entries) == 5


def test_ignore_patterns():
    patterns = ("*.tmp", ".DS_Store", "build/*")
    assert is_ignored("a/b/x.tmp", patterns)
    assert is_ignored("a/.DS_Store", patterns)
    assert is_ignored("build/out.o", patterns)
    assert not is_ignored("a/b/x.txt", patterns)


# -- baselines -------------------------------------------------------------


def test_create_and_retrieve_baseline(ws):
    ws.write("a.txt", "alpha")
    ws.write("sub/run.sh", "#!/bin/sh\n", 0o755)
    ws.write("scratch.tmp", "ignored")
    snapshot = ws.baseline()

    assert snapshot.file_count == 2
    assert snapshot.total_bytes == 15
    assert snapshot.error_count == 0
    assert snapshot.created_at.startswith("2025-01-15T12:00:")
    records = ws.db.baseline_files(snapshot.id)
    assert sorted(records) == ["a.txt", "sub/run.sh"]
    record = records["a.txt"]
    assert (record.size, record.sha256, record.extension) == (5, sha(b"alpha"), ".txt")
    assert record.mtime_ns == (ws.root / "a.txt").stat().st_mtime_ns
    assert ws.db.list_scans()[0].kind == "baseline"


def test_baseline_is_never_replaced_silently(ws):
    ws.write("a", "1")
    first = ws.baseline()
    ws.write("a", "2")
    with pytest.raises(scanner.BaselineExists):
        ws.baseline()
    assert ws.db.active_snapshot(ws.folder.id).id == first.id
    assert ws.db.baseline_files(first.id)["a"].sha256 == sha(b"1")

    second = ws.baseline(replace=True)
    assert second.id != first.id
    assert ws.db.baseline_files(second.id)["a"].sha256 == sha(b"2")
    assert [s.is_active for s in ws.db.list_snapshots(ws.folder.id)] == [True, False]
    assert ws.differences().total == 0


def test_cancelled_rebuild_keeps_the_old_baseline(ws):
    ws.write("a", "1")
    first = ws.baseline()
    ws.write("a", "2")
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(Cancelled):
        scanner.create_baseline(
            ws.db, ws.folder.id, ws.settings, replace_existing=True, cancel=cancel
        )
    assert ws.db.active_snapshot(ws.folder.id).id == first.id
    assert ws.db.list_scans()[0].status == "cancelled"


def test_scan_requires_a_baseline(ws):
    ws.add()
    with pytest.raises(scanner.NoBaseline):
        ws.scan()


# -- comparison ------------------------------------------------------------


def test_unchanged_folder_matches(ws):
    ws.write("a")
    ws.baseline()
    result = ws.scan()
    assert (result.status, result.events, result.differences) == ("completed", [], 0)
    assert result.files_checked == 1


def test_detects_modification_creation_and_deletion(ws):
    ws.write("changed.txt", "before")
    ws.write("removed.txt", "gone soon")
    ws.write("same.txt", "same")
    ws.baseline()
    ws.write("changed.txt", "after!")
    ws.write("new.txt", "brand new")
    (ws.root / "removed.txt").unlink()

    result = ws.scan()

    assert summary(result.events) == [
        ("created", "new.txt"),
        ("deleted", "removed.txt"),
        ("modified", "changed.txt"),
    ]
    modified = next(e for e in result.events if e.rel_path == "changed.txt")
    assert modified.baseline_sha256 == sha(b"before")
    assert modified.current_sha256 == sha(b"after!")
    found = ws.differences()
    assert (found.added, found.changed, found.missing) == (1, 1, 1)


def test_modification_is_found_even_if_size_and_mtime_are_unchanged(ws):
    path = ws.write("a", "AAAA")
    ws.baseline()
    stamp = path.stat()
    path.write_text("BBBB")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert summary(ws.scan().events) == [("modified", "a")]


def test_touching_a_file_is_not_a_modification(ws):
    path = ws.write("a")
    ws.baseline()
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    assert ws.scan().events == []


def test_reused_hashes_still_detect_changes(ws, monkeypatch):
    path = ws.write("a", "AAAA")
    ws.write("b", "stable")
    ws.baseline()
    ws.settings.reuse_unchanged_hashes = True
    read = []
    original = FolderReader.observe
    monkeypatch.setattr(
        FolderReader,
        "observe",
        lambda self, rel: read.append(rel) or original(self, rel),
    )
    stamp = path.stat()
    path.write_text("BBBB")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert summary(ws.scan().events) == [("modified", "a")]  # ctime still differs
    assert read == ["a"]  # the untouched file was not hashed again


def test_rename_is_identified_by_content(ws):
    ws.write("old.txt", "unique content")
    ws.baseline()
    (ws.root / "dir").mkdir()
    (ws.root / "old.txt").rename(ws.root / "dir" / "new.txt")

    events = ws.scan().events

    assert [(e.event_type, e.old_rel_path, e.rel_path) for e in events] == [
        (EventType.RENAMED, "old.txt", "dir/new.txt")
    ]
    assert ws.scan().events == []


def test_ambiguous_moves_are_not_guessed(ws):
    # Two identical files replaced by two identical copies with new identities.
    ws.write("a1", "twin")
    ws.write("a2", "twin")
    ws.baseline()
    ws.write("b1", "twin")
    ws.write("b2", "twin")
    (ws.root / "a1").unlink()
    (ws.root / "a2").unlink()
    types = [e.event_type for e in ws.scan().events]
    assert sorted(t.value for t in types) == ["created"] * 2 + ["deleted"] * 2


def test_identical_files_renamed_together_are_matched_by_file_id(ws):
    ws.write("a1", "twin")
    ws.write("a2", "twin")
    ws.baseline()
    (ws.root / "a1").rename(ws.root / "b1")
    (ws.root / "a2").rename(ws.root / "b2")
    pairs = sorted((e.old_rel_path, e.rel_path) for e in ws.scan().events)
    assert pairs == [("a1", "b1"), ("a2", "b2")]


def test_same_change_is_recorded_once(ws):
    ws.write("a", "1")
    ws.baseline()
    ws.write("a", "2")
    assert len(ws.scan().events) == 1
    repeat = ws.scan()
    assert repeat.events == [] and repeat.differences == 1
    ws.write("a", "3")
    assert summary(ws.scan().events) == [("modified", "a")]
    assert ws.db.count_events() == 2


def test_restored_content_is_reported(ws):
    ws.write("a", "original")
    ws.write("b", "keep")
    ws.baseline()
    ws.write("a", "tampered")
    (ws.root / "b").unlink()
    ws.scan()
    ws.write("a", "original")
    ws.write("b", "keep")
    assert summary(ws.scan().events) == [("restored", "a"), ("restored", "b")]
    assert ws.differences().total == 0


def test_deleted_file_recreated_with_other_content(ws):
    ws.write("a", "original")
    ws.baseline()
    (ws.root / "a").unlink()
    ws.scan()
    ws.write("a", "different")
    event = ws.scan().events[0]
    assert event.event_type is EventType.MODIFIED
    assert "after being missing" in event.explanation


def test_retargeted_symlink_is_a_modification(ws):
    ws.root.joinpath("link").symlink_to("/first")
    ws.baseline()
    ws.root.joinpath("link").unlink()
    ws.root.joinpath("link").symlink_to("/second")
    assert summary(ws.scan().events) == [("modified", "link")]


# -- inaccessible and missing ----------------------------------------------


def test_unreadable_file_is_incomplete_not_successful(ws, lock_down):
    ws.write("open", "x")
    secret = ws.write("secret", "y")
    ws.baseline()
    lock_down(secret)

    result = ws.scan()

    assert result.status == "incomplete"
    assert result.unverified == 1 and result.files_checked == 1
    assert summary(result.events) == [("check_failed", "secret")]
    assert "Permission denied" in result.events[0].explanation
    assert ws.scan().events == []  # reported once
    secret.chmod(0o600)
    recovered = ws.scan()
    assert (recovered.status, recovered.events) == ("completed", [])


def test_change_hidden_behind_a_permission_error_is_found_later(ws, lock_down):
    secret = ws.write("secret", "before")
    ws.baseline()
    secret.chmod(0)
    ws.scan()
    secret.chmod(0o600)
    secret.write_text("after")
    assert summary(ws.scan().events) == [("modified", "secret")]


def test_unreadable_file_at_baseline_time(ws, lock_down):
    secret = ws.write("secret", "y")
    lock_down(secret)
    snapshot = ws.baseline()
    assert snapshot.error_count == 1
    assert ws.db.baseline_files(snapshot.id)["secret"].sha256 is None
    result = ws.scan()
    assert (result.status, result.events) == ("incomplete", [])
    secret.chmod(0o600)
    result = ws.scan()
    # Readable now, but there is nothing to compare it with: still unverified.
    assert result.status == "incomplete" and result.unverified == 1


def test_unreadable_directory_does_not_report_deletions(ws, lock_down):
    ws.write("private/a", "1")
    ws.write("private/b", "2")
    ws.baseline()
    lock_down(ws.root / "private")

    result = ws.scan()

    assert summary(result.events) == [("check_failed", "private/")]
    assert result.status == "incomplete"
    assert ws.differences().missing == 0
    (ws.root / "private").chmod(0o755)
    assert ws.scan().status == "completed"
    assert ws.differences().unverified == 0


def test_missing_folder_does_not_report_every_file_deleted(ws):
    ws.write("a")
    ws.write("b")
    ws.baseline()
    ws.root.rename(ws.base / "moved")

    result = ws.scan()

    assert result.status == "failed"
    assert summary(result.events) == [("check_failed", "./")]
    assert ws.db.query_events()[0].filename == "watched"
    assert ws.differences().missing == 0
    assert ws.scan().events == []
    (ws.base / "moved").rename(ws.root)
    assert ws.scan().status == "completed"


def test_deleted_subdirectory_reports_its_files(ws):
    ws.write("sub/a", "1")
    ws.write("sub/b", "2")
    ws.baseline()
    shutil.rmtree(ws.root / "sub")
    assert summary(ws.scan().events) == [("deleted", "sub/a"), ("deleted", "sub/b")]


def test_monitored_files_are_not_modified(ws):
    path = ws.write("a", "precious", 0o640)
    before = path.stat()
    ws.baseline()
    ws.scan()
    after = path.stat()
    assert (before.st_mode, before.st_mtime_ns, before.st_ctime_ns, before.st_size) == (
        after.st_mode, after.st_mtime_ns, after.st_ctime_ns, after.st_size
    )  # fmt: skip
    assert os.listdir(ws.root) == ["a"]
