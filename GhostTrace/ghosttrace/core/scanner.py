"""Filesystem traversal and file-record collection."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class FileRecord:
    path: str
    name: str
    extension: str
    size: int
    created: float | None
    modified: float
    accessed: float
    is_hidden: bool


@dataclass(frozen=True, slots=True)
class ScanError:
    path: str
    operation: str
    message: str


ErrorCallback = Callable[[ScanError], None]


def scan_files(
    root: str | os.PathLike[str], on_error: ErrorCallback | None = None
) -> Iterator[FileRecord]:
    """Yield regular files below *root* without following symbolic links."""
    root_path = Path(root).expanduser().resolve(strict=True)
    if not root_path.is_dir():
        raise NotADirectoryError(os.fspath(root_path))

    pending = [root_path]
    visited: set[tuple[int, int]] = set()

    while pending:
        directory = pending.pop()
        try:
            directory_stat = directory.stat(follow_symlinks=False)
            identity = (directory_stat.st_dev, directory_stat.st_ino)
            if identity in visited:
                continue
            visited.add(identity)
            entries = os.scandir(directory)
        except OSError as error:
            _report_error(on_error, directory, "scandir", error)
            continue

        with entries:
            try:
                for entry in entries:
                    entry_path = Path(entry.path)
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry_path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        file_stat = entry.stat(follow_symlinks=False)
                    except OSError as error:
                        _report_error(on_error, entry_path, "stat", error)
                        continue

                    created = getattr(file_stat, "st_birthtime", None)
                    if created is None and os.name == "nt":
                        created = file_stat.st_ctime
                    yield FileRecord(
                        path=os.fspath(entry_path),
                        name=entry.name,
                        extension=entry_path.suffix.lower(),
                        size=file_stat.st_size,
                        created=created,
                        modified=file_stat.st_mtime,
                        accessed=file_stat.st_atime,
                        is_hidden=entry.name.startswith(".")
                        or bool(getattr(file_stat, "st_file_attributes", 0) & 0x2),
                    )
            except OSError as error:
                _report_error(on_error, directory, "scandir", error)


def _report_error(
    callback: ErrorCallback | None,
    path: Path,
    operation: str,
    error: OSError,
) -> None:
    if callback is not None:
        callback(ScanError(os.fspath(path), operation, str(error)))
