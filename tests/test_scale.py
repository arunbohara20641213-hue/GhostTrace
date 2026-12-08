import pytest

from ghosttrace.core.scanner import scan_files
from ghosttrace.database.storage import Storage

pytestmark = pytest.mark.slow


def test_scans_100k_generated_files(tmp_path):
    root = tmp_path / "evidence"
    for directory_number in range(100):
        directory = root / f"dir-{directory_number:03}"
        directory.mkdir(parents=True)
        for file_number in range(1000):
            (directory / f"file-{file_number:04}.bin").touch()

    assert sum(1 for _ in scan_files(root)) == 100_000


def test_inserts_100k_rows_in_one_batch(tmp_path):
    with Storage(tmp_path / "large.sqlite3") as storage:
        scan_id = storage.create_scan("generated")

        def records():
            for index in range(100_000):
                path = f"generated/file-{index:06}.bin"
                yield {
                    "path": path,
                    "name": path.rsplit("/", 1)[-1],
                    "ext": ".bin",
                    "size": index % 4096,
                    "created": None,
                    "modified": float(index),
                    "accessed": float(index),
                    "sha256": None,
                    "detected_type": "Unknown",
                    "category": "other",
                    "declared_ext_matches": None,
                    "is_hidden": False,
                    "entropy": None,
                }

        assert storage.insert_files(scan_id, records()) == 100_000
        count = storage.connection.execute(
            "SELECT COUNT(*) FROM files WHERE scan_id = ?", (scan_id,)
        ).fetchone()[0]

    assert count == 100_000
