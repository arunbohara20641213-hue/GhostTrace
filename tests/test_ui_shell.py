from pathlib import Path


def test_core_modules_do_not_import_ui():
    workspace = Path(__file__).resolve().parents[1]
    core_files = list((workspace / "ghosttrace" / "core").glob("*.py"))

    offenders = [
        str(path)
        for path in core_files
        if "PySide6" in path.read_text(encoding="utf-8")
        or "ghosttrace.ui" in path.read_text(encoding="utf-8")
    ]

    assert offenders == []


def test_scan_worker_runs_core_scan(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "sample.txt").write_text("hello", encoding="utf-8")
    database = tmp_path / "case.sqlite3"

    from ghosttrace.ui.workers import ScanWorker

    worker = ScanWorker(evidence, database)
    progress = []
    finished = []
    worker.progress.connect(lambda count, path: progress.append((count, path)))
    worker.finished.connect(lambda scan_id, count, size: finished.append((scan_id, count, size)))

    worker.run()

    assert progress == [(1, str(evidence / "sample.txt"))]
    assert finished == [(1, 1, 5)]


def test_main_window_constructs_with_offscreen_qt(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    from PySide6.QtWidgets import QApplication

    from ghosttrace.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    window = MainWindow()

    assert window.windowTitle() == "GhostTrace"
    assert window.folder_label.text() == "Drop a folder here or choose a folder"
    window.close()
    app.processEvents()


def test_central_dark_theme_exists(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    from PySide6.QtWidgets import QApplication

    from ghosttrace.ui.main_window import apply_theme

    app = QApplication.instance() or QApplication([])
    apply_theme(app)

    assert "#17191d" in app.styleSheet()
    assert "QTableView" in app.styleSheet()


def test_ui_optional_extra_declared():
    import tomllib

    workspace = Path(__file__).resolve().parents[1]
    project = tomllib.loads((workspace / "pyproject.toml").read_text(encoding="utf-8"))

    extras = project["project"]["optional-dependencies"]
    assert any("pyside6" in dependency.lower() for dependency in extras["ui"])
    assert project["project"]["gui-scripts"]["ghosttrace-ui"] == "ghosttrace.ui.main_window:main"
