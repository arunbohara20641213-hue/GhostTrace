import sqlite3

from ghosttrace.cli import main


def test_scan_command_processes_folder_and_persists_inventory(tmp_path, capsys):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "photo.jpg").write_bytes(b"\xff\xd8\xffimage-data")
    (evidence / "notes.txt").write_text("case notes", encoding="utf-8")
    database = tmp_path / "case.sqlite3"

    exit_code = main(["scan", str(evidence), "--db", str(database)])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Files" in output
    assert "2" in output
    with sqlite3.connect(database) as connection:
        files = connection.execute(
            "SELECT name, detected_type, sha256 FROM files ORDER BY name"
        ).fetchall()
        summary = connection.execute("SELECT file_count, total_bytes FROM scans").fetchone()

    assert files[0][0] == "notes.txt"
    assert files[1][0] == "photo.jpg"
    assert files[1][1] == "JPEG image"
    assert files[1][2]
    assert summary == (2, len(b"\xff\xd8\xffimage-data") + len("case notes"))


def test_incremental_scan_reuses_hash_for_unchanged_file(tmp_path, monkeypatch):
    from ghosttrace import cli

    file_path = tmp_path / "unchanged.txt"
    file_path.write_bytes(b"unchanged")
    record = cli.scan_files(file_path.parent).__next__()
    previous = {
        "path": str(file_path),
        "size": file_path.stat().st_size,
        "modified": record.modified,
        "sha256": "previous-digest",
        "entropy": 3.25,
    }
    monkeypatch.setattr(
        cli,
        "sha256_file",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("rehash occurred")),
    )
    monkeypatch.setattr(
        cli,
        "calculate_entropy",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("entropy recalculated")),
    )

    row = cli._file_row(record, lambda _error: None, previous)

    assert row["sha256"] == "previous-digest"
    assert row["entropy"] == 3.25


def test_report_cli_builds_html(tmp_path, capsys):
    from ghosttrace.database.storage import Storage

    database = tmp_path / "report.sqlite3"
    output = tmp_path / "case.html"
    with Storage(database) as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.finish_scan(scan_id, 0, 0)

    exit_code = main(
        [
            "report",
            str(scan_id),
            "--case-name",
            "CLI Case",
            "--output",
            str(output),
            "--db",
            str(database),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Report:" in captured.out
    assert output.exists()
    assert "CLI Case" in output.read_text(encoding="utf-8")


def test_phase2_cli_parses_all_commands():
    from ghosttrace.cli import build_parser

    parser = build_parser()

    dupes = parser.parse_args(["dupes", "3", "--db", "case.sqlite3"])
    timeline = parser.parse_args(["timeline", "3", "--bucket", "hour"])
    diff = parser.parse_args(["diff", "1", "2", "--db", "case.sqlite3"])
    report = parser.parse_args(["report", "3", "--pdf", "case.pdf"])

    assert dupes.command == "dupes"
    assert dupes.scan_id == 3
    assert timeline.bucket == "hour"
    assert diff.scan1 == 1
    assert diff.scan2 == 2
    assert report.command == "report"
    assert str(report.pdf) == "case.pdf"


def test_diff_command_uses_persisted_scans(tmp_path, capsys):
    import sqlite3

    database = tmp_path / "case.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.executescript(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, root_path TEXT, started_at TEXT, "
            "finished_at TEXT, file_count INTEGER, total_bytes INTEGER);"
            "CREATE TABLE files (id INTEGER PRIMARY KEY, scan_id INTEGER, path TEXT, name TEXT, "
            "ext TEXT, size INTEGER, created REAL, modified REAL, accessed REAL, sha256 TEXT, "
            "detected_type TEXT, category TEXT, declared_ext_matches INTEGER, is_hidden INTEGER, "
            "entropy REAL);"
        )

    exit_code = main(["diff", "1", "2", "--db", str(database)])

    assert exit_code == 0
    assert "Added (0)" in capsys.readouterr().out


def test_scan_command_rejects_missing_folder(tmp_path, capsys):
    exit_code = main(["scan", str(tmp_path / "missing")])

    assert exit_code == 2
    assert "not a directory" in capsys.readouterr().err
