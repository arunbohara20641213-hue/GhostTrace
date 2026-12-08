from ghosttrace.core.diff import (
    FileFingerprint,
    compare_scans,
    diff_fingerprints,
    should_rehash,
)
from ghosttrace.database.storage import Storage


def test_incremental_rescan_skips_unchanged_file():
    previous = FileFingerprint("C:/Evidence/a.txt", 10, 100.0, "hash")
    current = FileFingerprint("C:/Evidence/a.txt", 10, 100.0)

    assert should_rehash(previous, current) is False


def test_incremental_rescan_rehashes_new_or_changed_file():
    assert should_rehash(None, FileFingerprint("C:/Evidence/new.txt", 1, 1.0)) is True
    assert (
        should_rehash(
            FileFingerprint("C:/Evidence/a.txt", 10, 100.0, "old"),
            FileFingerprint("C:/Evidence/a.txt", 11, 101.0),
        )
        is True
    )


def test_diff_reports_added_removed_and_modified(tmp_path):
    previous = [
        FileFingerprint("C:/Evidence/removed.txt", 1, 1.0),
        FileFingerprint("C:/Evidence/changed.txt", 1, 1.0),
        FileFingerprint("C:/Evidence/same.txt", 1, 1.0),
    ]
    current = [
        FileFingerprint("C:/Evidence/added.txt", 1, 1.0),
        FileFingerprint("C:/Evidence/changed.txt", 2, 2.0),
        FileFingerprint("C:/Evidence/same.txt", 1, 1.0),
    ]

    diff = diff_fingerprints(previous, current)

    assert diff.added == ("C:/Evidence/added.txt",)
    assert diff.removed == ("C:/Evidence/removed.txt",)
    assert diff.modified == ("C:/Evidence/changed.txt",)


def test_compares_persisted_scans(tmp_path):
    record = {
        "ext": ".txt",
        "size": 1,
        "created": None,
        "accessed": 1.0,
        "sha256": "hash",
        "detected_type": "Unknown",
        "category": "other",
        "declared_ext_matches": None,
        "is_hidden": False,
        "entropy": None,
    }
    with Storage(tmp_path / "diff.sqlite3") as storage:
        old_scan = storage.create_scan("C:/Evidence")
        new_scan = storage.create_scan("C:/Evidence")
        storage.insert_files(
            old_scan,
            [{**record, "path": "C:/Evidence/old.txt", "name": "old.txt", "modified": 1.0}],
        )
        storage.insert_files(
            new_scan,
            [{**record, "path": "C:/Evidence/new.txt", "name": "new.txt", "modified": 2.0}],
        )

        diff = compare_scans(storage, old_scan, new_scan)

    assert diff.added == ("C:/Evidence/new.txt",)
    assert diff.removed == ("C:/Evidence/old.txt",)
    assert diff.modified == ()
