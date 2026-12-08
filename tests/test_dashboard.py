from pathlib import Path


def test_dashboard_optional_dependencies_declared():
    import tomllib

    workspace = Path(__file__).resolve().parents[1]
    project = tomllib.loads((workspace / "pyproject.toml").read_text(encoding="utf-8"))
    ui_extra = project["project"]["optional-dependencies"]["ui"]

    assert any("plotly" in dependency.lower() for dependency in ui_extra)


def test_build_dashboard_html_contains_all_charts(tmp_path):
    from ghosttrace.database.storage import Storage
    from ghosttrace.ui.dashboard import build_dashboard_html

    database = tmp_path / "dashboard.sqlite3"
    with Storage(database) as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.insert_files(
            scan_id,
            [
                {
                    "path": "C:/Evidence/report.pdf",
                    "name": "report.pdf",
                    "ext": ".pdf",
                    "size": 500,
                    "created": None,
                    "modified": 1765224000.0,
                    "accessed": 1765224000.0,
                    "sha256": "abc",
                    "detected_type": "PDF document",
                    "category": "document",
                    "declared_ext_matches": True,
                    "is_hidden": False,
                    "entropy": 5.0,
                },
                {
                    "path": "C:/Evidence/image.jpg",
                    "name": "image.jpg",
                    "ext": ".jpg",
                    "size": 100,
                    "created": None,
                    "modified": 1765224000.0,
                    "accessed": 1765224000.0,
                    "sha256": "def",
                    "detected_type": "JPEG image",
                    "category": "image",
                    "declared_ext_matches": True,
                    "is_hidden": False,
                    "entropy": 6.0,
                },
            ],
        )
        file_id = storage.connection.execute(
            "SELECT id FROM files WHERE scan_id = ? AND name = 'report.pdf'",
            (scan_id,),
        ).fetchone()["id"]
        storage.insert_flags(file_id, [("test_rule", "high", "Test detail")])

    html = build_dashboard_html(database, scan_id)

    assert "File types" in html
    assert "Size distribution" in html
    assert "Files modified by day" in html
    assert "Top largest files" in html
    assert "Flags by severity" in html
    assert "plotly" in html.lower()
