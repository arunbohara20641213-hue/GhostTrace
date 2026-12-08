import sqlite3

import pytest

from ghosttrace.database.storage import Storage


def _file_record(path="C:/evidence/a.txt"):
    return {
        "path": path,
        "name": path.rsplit("/", 1)[-1],
        "ext": ".txt",
        "size": 4,
        "created": None,
        "modified": 1.0,
        "accessed": 1.0,
        "sha256": "abcd",
        "detected_type": "Unknown",
        "category": "other",
        "declared_ext_matches": None,
        "is_hidden": False,
        "entropy": None,
    }


def test_creates_schema_and_persists_scan_summary(tmp_path):
    with Storage(tmp_path / "scan.sqlite3") as storage:
        scan_id = storage.create_scan("C:/evidence", "2026-01-01T00:00:00+00:00")
        inserted = storage.insert_files(scan_id, [_file_record()])
        storage.insert_scan_errors(scan_id, [("C:/evidence/no-access", "scandir", "denied")])
        storage.finish_scan(scan_id, 1, 4)

        summary = storage.get_scan_summary(scan_id)
        file_row = storage.connection.execute(
            "SELECT * FROM files WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        error_count = storage.connection.execute(
            "SELECT COUNT(*) FROM scan_errors WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]

    assert inserted == 1
    assert summary["file_count"] == 1
    assert summary["total_bytes"] == 4
    assert file_row["is_hidden"] == 0
    assert error_count == 1


def test_batch_insert_rolls_back_on_constraint_failure(tmp_path):
    with Storage(tmp_path / "scan.sqlite3") as storage:
        scan_id = storage.create_scan("C:/evidence")
        storage.insert_files(scan_id, [_file_record()])

        with pytest.raises(sqlite3.IntegrityError):
            storage.insert_files(scan_id, [_file_record("C:/evidence/b.txt"), _file_record()])

        count = storage.connection.execute(
            "SELECT COUNT(*) FROM files WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]

    assert count == 1


def test_enforces_foreign_keys(tmp_path):
    with Storage(tmp_path / "scan.sqlite3") as storage:
        with pytest.raises(sqlite3.IntegrityError):
            storage.insert_files(999, [_file_record()])
