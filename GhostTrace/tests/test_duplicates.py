from ghosttrace.core.duplicates import find_duplicates, total_wasted_bytes
from ghosttrace.core.scanner import FileRecord


def record(path: str, size: int) -> FileRecord:
    return FileRecord(
        path=path,
        name=path.rsplit("/", 1)[-1],
        extension=".txt",
        size=size,
        created=None,
        modified=1.0,
        accessed=1.0,
        is_hidden=False,
    )


def test_finds_duplicates_after_staged_hashes(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    unique = tmp_path / "unique.bin"
    first.write_bytes(b"same-prefix" + b"X" * 100)
    second.write_bytes(b"same-prefix" + b"X" * 100)
    unique.write_bytes(b"different" + b"Y" * 100)

    records = [
        record(str(first), first.stat().st_size),
        record(str(second), second.stat().st_size),
        record(str(unique), unique.stat().st_size),
    ]

    groups = find_duplicates(records)

    assert len(groups) == 1
    assert set(groups[0].paths) == {str(first), str(second)}
    assert groups[0].wasted_bytes == first.stat().st_size
    assert total_wasted_bytes(groups) == first.stat().st_size


def test_skips_full_hash_for_nonmatching_partial_prefixes(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first.write_bytes(b"A" * 500)
    second.write_bytes(b"B" * 500)
    full_hash_calls = []

    groups = find_duplicates(
        [record(str(first), 500), record(str(second), 500)],
        full_hash=lambda path: full_hash_calls.append(path),
    )

    assert groups == []
    assert full_hash_calls == []


def test_skips_full_hash_for_unique_sizes(tmp_path):
    one = tmp_path / "one.bin"
    two = tmp_path / "two.bin"
    one.write_bytes(b"one")
    two.write_bytes(b"two-two")
    full_hash_calls = []

    groups = find_duplicates(
        [record(str(one), 3), record(str(two), 7)],
        full_hash=lambda path: full_hash_calls.append(path),
    )

    assert groups == []
    assert full_hash_calls == []


def test_empty_files_are_duplicates(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.touch()
    second.touch()

    groups = find_duplicates([record(str(first), 0), record(str(second), 0)])

    assert len(groups) == 1
    assert groups[0].size == 0
    assert groups[0].wasted_bytes == 0
