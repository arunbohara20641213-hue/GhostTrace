import hashlib

import pytest

from ghosttrace.core.hasher import CHUNK_SIZE, sha256_file


def test_hash_matches_sha256_and_reports_progress(tmp_path):
    content = b"ghosttrace" * (CHUNK_SIZE // 10 + 3)
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(content)
    progress = []

    result = sha256_file(file_path, lambda read, total: progress.append((read, total)))

    assert result == hashlib.sha256(content).hexdigest()
    assert progress[-1] == (len(content), len(content))
    assert all(0 < read <= len(content) and total == len(content) for read, total in progress)


def test_hashes_empty_file_and_reports_completion(tmp_path):
    file_path = tmp_path / "empty"
    file_path.touch()
    progress = []

    result = sha256_file(file_path, lambda read, total: progress.append((read, total)))

    assert result == hashlib.sha256(b"").hexdigest()
    assert progress == [(0, 0)]


def test_rejects_non_positive_chunk_size(tmp_path):
    file_path = tmp_path / "sample"
    file_path.touch()

    with pytest.raises(ValueError):
        sha256_file(file_path, chunk_size=0)
