from __future__ import annotations


def test_lazy_model_and_filter(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    from PySide6.QtWidgets import QApplication

    from ghosttrace.database.storage import Storage
    from ghosttrace.ui.explorer import ExplorerWidget, FileTableModel

    app = QApplication.instance() or QApplication([])
    database = tmp_path / "explorer.sqlite3"
    with Storage(database) as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.insert_files(
            scan_id,
            [
                {
                    "path": "C:/Evidence/report.txt",
                    "name": "report.txt",
                    "ext": ".txt",
                    "size": 10,
                    "created": None,
                    "modified": 100.0,
                    "accessed": 100.0,
                    "sha256": "abc",
                    "detected_type": "Text",
                    "category": "document",
                    "declared_ext_matches": True,
                    "is_hidden": False,
                    "entropy": 3.0,
                },
                {
                    "path": "C:/Evidence/image.jpg",
                    "name": "image.jpg",
                    "ext": ".jpg",
                    "size": 20,
                    "created": None,
                    "modified": 200.0,
                    "accessed": 200.0,
                    "sha256": "def",
                    "detected_type": "JPEG image",
                    "category": "image",
                    "declared_ext_matches": True,
                    "is_hidden": True,
                    "entropy": 4.0,
                },
            ],
        )

    model = FileTableModel(database, scan_id)
    assert model.rowCount() == 2
    assert model.data(model.index(0, 0)) == "image.jpg"

    explorer = ExplorerWidget(database, scan_id)
    explorer.proxy.set_filter("report")
    assert explorer.proxy.rowCount() == 1

    explorer.close()
    model.close()
    app.processEvents()


def test_filter_proxy_is_available():
    from ghosttrace.ui.explorer import FileFilterProxy

    assert FileFilterProxy is not None
