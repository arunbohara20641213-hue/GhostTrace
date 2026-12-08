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


def test_scan_command_rejects_missing_folder(tmp_path, capsys):
    exit_code = main(["scan", str(tmp_path / "missing")])

    assert exit_code == 2
    assert "not a directory" in capsys.readouterr().err
