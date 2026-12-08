from __future__ import annotations

import os

import pytest

from ghosttrace.core.scanner import ScanError, scan_files


def test_scans_nested_files_and_collects_basic_fields(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    (tmp_path / ".hidden.txt").write_bytes(b"abc")
    (nested / "photo.JPG").write_bytes(b"12345")

    records = list(scan_files(tmp_path))

    assert {record.name for record in records} == {".hidden.txt", "photo.JPG"}
    hidden = next(record for record in records if record.name == ".hidden.txt")
    assert hidden.extension == ".txt"
    assert hidden.size == 3
    assert hidden.is_hidden
    assert os.path.isabs(hidden.path)


def test_does_not_follow_symlinks(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "inside.bin").write_bytes(b"x")
    link = tmp_path / "linked"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (NotImplementedError, OSError):
        pytest.skip("symlink creation is unavailable")

    assert [record.name for record in scan_files(tmp_path)] == ["inside.bin"]


def test_reports_directory_errors_and_continues(tmp_path, monkeypatch):
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    (tmp_path / "visible.txt").write_text("ok", encoding="utf-8")
    original_scandir = os.scandir
    errors: list[ScanError] = []

    def scandir(path):
        if os.fspath(path) == os.fspath(blocked):
            raise PermissionError("denied")
        return original_scandir(path)

    monkeypatch.setattr("ghosttrace.core.scanner.os.scandir", scandir)

    records = list(scan_files(tmp_path, errors.append))

    assert [record.name for record in records] == ["visible.txt"]
    assert errors == [ScanError(os.fspath(blocked), "scandir", "denied")]


def test_rejects_non_directory_root(tmp_path):
    file_path = tmp_path / "file.txt"
    file_path.touch()

    with pytest.raises(NotADirectoryError):
        list(scan_files(file_path))
