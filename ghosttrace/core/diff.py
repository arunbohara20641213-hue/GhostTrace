"""Incremental rescan and comparison between scans."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FileFingerprint:
    path: str
    size: int
    mtime: float
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ScanDiff:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    modified: tuple[str, ...]


def should_rehash(previous: FileFingerprint | None, current: FileFingerprint) -> bool:
    if previous is None:
        return True
    return not (
        previous.path == current.path
        and previous.size == current.size
        and previous.mtime == current.mtime
    )


def diff_fingerprints(
    previous: Iterable[FileFingerprint],
    current: Iterable[FileFingerprint],
) -> ScanDiff:
    old_by_path = {fingerprint.path: fingerprint for fingerprint in previous}
    new_by_path = {fingerprint.path: fingerprint for fingerprint in current}

    added = tuple(sorted(set(new_by_path) - set(old_by_path)))
    removed = tuple(sorted(set(old_by_path) - set(new_by_path)))
    modified = tuple(
        sorted(
            path
            for path in set(old_by_path) & set(new_by_path)
            if should_rehash(old_by_path[path], new_by_path[path])
        )
    )
    return ScanDiff(added=added, removed=removed, modified=modified)


def compare_scans(storage, previous_scan_id: int, current_scan_id: int) -> ScanDiff:
    def fingerprints(scan_id: int) -> list[FileFingerprint]:
        rows = storage.connection.execute(
            "SELECT path, size, modified, sha256 FROM files WHERE scan_id = ?",
            (scan_id,),
        ).fetchall()
        return [
            FileFingerprint(
                path=row["path"],
                size=int(row["size"]),
                mtime=float(row["modified"]),
                sha256=row["sha256"],
            )
            for row in rows
        ]

    return diff_fingerprints(fingerprints(previous_scan_id), fingerprints(current_scan_id))
