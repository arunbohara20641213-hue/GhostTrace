from datetime import UTC, datetime

from ghosttrace.core.timeline import modified_before_created, query_timeline
from ghosttrace.database.storage import Storage


def timestamps(year, month, day, hour):
    return datetime(year, month, day, hour, tzinfo=UTC).timestamp()


def test_buckets_timeline_by_day_and_range(tmp_path):
    with Storage(tmp_path / "timeline.sqlite3") as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.insert_files(
            scan_id,
            [
                {
                    "path": "C:/Evidence/a.txt",
                    "name": "a.txt",
                    "ext": ".txt",
                    "size": 10,
                    "created": 1.0,
                    "modified": timestamps(2026, 12, 8, 10),
                    "accessed": 1.0,
                    "sha256": None,
                    "detected_type": "Unknown",
                    "category": "other",
                    "declared_ext_matches": None,
                    "is_hidden": False,
                    "entropy": None,
                },
                {
                    "path": "C:/Evidence/b.txt",
                    "name": "b.txt",
                    "ext": ".txt",
                    "size": 20,
                    "created": 1.0,
                    "modified": timestamps(2026, 12, 8, 11),
                    "accessed": 1.0,
                    "sha256": None,
                    "detected_type": "Unknown",
                    "category": "other",
                    "declared_ext_matches": None,
                    "is_hidden": False,
                    "entropy": None,
                },
            ],
        )

        day_entries = query_timeline(storage.connection, scan_id, bucket="day")
        hour_entries = query_timeline(storage.connection, scan_id, bucket="hour")
        range_entries = query_timeline(
            storage.connection,
            scan_id,
            start=timestamps(2026, 12, 8, 11),
            end=timestamps(2026, 12, 8, 12),
            bucket="day",
        )

    assert day_entries[0].bucket == "2026-12-08"
    assert day_entries[0].file_count == 2
    assert day_entries[0].total_bytes == 30
    assert [entry.file_count for entry in hour_entries] == [1, 1]
    assert len(range_entries) == 1
    assert range_entries[0].file_count == 1


def test_rejects_unknown_bucket(tmp_path):
    with Storage(tmp_path / "timeline.sqlite3") as storage:
        scan_id = storage.create_scan("C:/Evidence")
        try:
            query_timeline(storage.connection, scan_id, bucket="week")
        except ValueError as error:
            assert "bucket" in str(error)
        else:
            raise AssertionError("unknown bucket should fail")


def test_finds_modified_before_created(tmp_path):
    with Storage(tmp_path / "timeline.sqlite3") as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.insert_files(
            scan_id,
            [
                {
                    "path": "C:/Evidence/reversed.txt",
                    "name": "reversed.txt",
                    "ext": ".txt",
                    "size": 1,
                    "created": 2_000_000_000,
                    "modified": 1_000_000_000,
                    "accessed": 1.0,
                    "sha256": None,
                    "detected_type": "Unknown",
                    "category": "other",
                    "declared_ext_matches": None,
                    "is_hidden": False,
                    "entropy": None,
                }
            ],
        )

        anomalies = modified_before_created(storage.connection, scan_id)

    assert len(anomalies) == 1
    assert anomalies[0]["name"] == "reversed.txt"
