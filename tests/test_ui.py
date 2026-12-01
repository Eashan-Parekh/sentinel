"""The interface, driven off-screen against temporary folders."""

from __future__ import annotations

import time

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog, QFileDialog

from app.models import Level
from ui.folders import AddFolderDialog
from ui.main_window import MainWindow
from ui.styles import apply_theme


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    apply_theme(application)
    return application


@pytest.fixture
def window(app, ws):
    main = MainWindow(ws.db)
    main.asked = []
    main.answer = True
    main.errors = []

    def confirm(title, text, accept, warning=False):
        main.asked.append((title, text, warning))
        return main.answer

    # Modal dialogs would wait for a person.
    main.confirm = confirm
    main.show_error = lambda title, text: main.errors.append((title, text))
    main.show()
    main.start()
    yield main
    main.close()
    assert main.stopped_cleanly


def wait_for(app, condition, timeout=20.0):
    deadline = time.monotonic() + timeout
    while True:
        app.processEvents()
        if condition():
            return
        assert time.monotonic() < deadline, "interface did not reach expected state"
        time.sleep(0.02)


def add_with_baseline(app, ws, window):
    window.show_page(1)
    window.folders.add_folder(str(ws.root), Level.MEDIUM)
    wait_for(
        app,
        lambda: ws.db.list_folders()
        and ws.db.active_snapshot(ws.db.list_folders()[0].id)
        and not window.engine.busy,
    )
    ws.folder = ws.db.list_folders()[0]


def test_complete_workflow(app, ws, window):
    ws.write("keep.txt", "1")
    add_with_baseline(app, ws, window)
    assert window.asked[0][0] == "Create a trusted baseline?"

    ws.write("keep.txt", "2")
    ws.write("added.sh", "#!/bin/sh\n")
    wait_for(app, lambda: ws.db.count_events() == 2)

    window.show_page(0)
    assert window.overview.stats.values[0].text() == "1"
    assert window.overview.stats.values[1].text() == "2"
    assert "differ" in window.overview.headline.text()

    window.show_page(2)
    assert window.activity.table.rows_model.rowCount() == 2
    window.activity.search.setText("added")
    wait_for(app, lambda: window.activity.table.rows_model.rowCount() == 1)
    window.activity.table.selectRow(0)
    assert window.activity.detail.current.rel_path == "added.sh"
    window.activity.clear_filters()
    assert window.activity.table.rows_model.rowCount() == 2

    window.show_page(3)
    window.reports.export(str(ws.base / "report"), "json")
    assert (ws.base / "report.json").exists()
    window.reports.export(str(ws.root / "report"), "csv")
    assert window.errors and not (ws.root / "report.csv").exists()


def test_replacing_a_baseline_needs_confirmation(app, ws, window):
    ws.write("a", "1")
    add_with_baseline(app, ws, window)
    original = ws.db.active_snapshot(ws.folder.id)
    window.show_page(1)

    window.answer = False
    window.folders.create_baseline()
    wait_for(app, lambda: not window.engine.busy)
    title, text, warning = window.asked[-1]
    assert title == "Replace the trusted baseline?" and warning
    assert "reference for all future integrity checks" in text
    assert ws.db.active_snapshot(ws.folder.id) == original

    window.answer = True
    window.folders.create_baseline()
    wait_for(app, lambda: ws.db.active_snapshot(ws.folder.id).id != original.id)


def test_remove_folder_and_save_settings(app, ws, window):
    add_with_baseline(app, ws, window)
    window.show_page(4)
    assert not window.settings.save_button.isEnabled()
    window.settings.max_files.setValue(500)
    assert window.settings.save_button.isEnabled()
    window.settings.save()
    assert ws.db.load_settings().max_files == 500

    window.show_page(1)
    window.answer = False
    window.folders.remove_folder()
    assert ws.db.list_folders()
    window.answer = True
    window.folders.remove_folder()
    assert not ws.db.list_folders() and ws.root.exists()


def test_rejected_folder_shows_an_error(app, ws, window):
    window.folders.add_folder(str(ws.base / "absent"), Level.LOW)
    wait_for(app, lambda: window.errors)
    assert window.errors[0][0] == "Folder not added"


@pytest.mark.parametrize("press_accept", [True, False])
def test_real_confirmation_dialog(app, ws, press_accept):
    main = MainWindow(ws.db)
    seen = {}

    def answer():
        box = app.activeModalWidget()
        seen["default"] = box.defaultButton().text()
        wanted = "Replace baseline" if press_accept else "Cancel"
        next(b for b in box.buttons() if b.text().replace("&", "") == wanted).click()

    QTimer.singleShot(50, answer)
    result = main.confirm("Replace?", "Details", "Replace baseline", warning=True)
    assert result is press_accept
    assert seen["default"].replace("&", "") == "Cancel"  # safe choice is the default


def test_real_error_dialog(app, ws):
    main = MainWindow(ws.db)
    QTimer.singleShot(50, lambda: app.activeModalWidget().accept())
    main.show_error("Title", "Text")


def test_add_and_export_buttons_open_their_dialogs(app, ws, window, monkeypatch):
    ws.write("a")
    monkeypatch.setattr(
        QFileDialog, "getExistingDirectory", lambda *_a, **_k: str(ws.root)
    )
    monkeypatch.setattr(AddFolderDialog, "exec", lambda self: QDialog.Accepted)
    window.show_page(1)
    window.folders.choose_folder()
    wait_for(
        app,
        lambda: ws.db.list_folders()
        and ws.db.active_snapshot(ws.db.list_folders()[0].id)
        and not window.engine.busy,
    )
    target = str(ws.base / "chosen.csv")
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *_a, **_k: (target, "")
    )
    window.show_page(3)
    window.reports.choose_export("csv")
    assert (ws.base / "chosen.csv").exists()


def test_reveal_only_selects_the_file_in_finder(app, ws, window, monkeypatch):
    ws.write("a", "1")
    add_with_baseline(app, ws, window)
    ws.write("a", "2")
    wait_for(app, lambda: ws.db.count_events() == 1)
    window.show_event(ws.db.query_events()[0].id)
    commands = []
    monkeypatch.setattr("ui.activity.subprocess.Popen", commands.append)
    window.activity.detail.reveal.click()
    window.activity.detail.copy.click()
    path = str(ws.root.resolve() / "a")
    assert commands == [["/usr/bin/open", "-R", path]]
    assert QApplication.clipboard().text() == path
