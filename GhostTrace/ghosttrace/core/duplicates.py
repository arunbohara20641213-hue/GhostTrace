"""Duplicate file detection using staged hashing."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from ghosttrace.core.hasher import sha256_file
from ghosttrace.core.scanner import FileRecord

PARTIAL_CHUNK_SIZE = 4 * 1024


@dataclass(frozen=True, slots=True)
class DuplicateGroup:
    size: int
    sha256: str
    paths: tuple[str, ...]

    @property
    def wasted_bytes(self) -> int:
        return self.size * (len(self.paths) - 1)


def partial_sha256(path: str, chunk_size: int = PARTIAL_CHUNK_SIZE) -> str:
    """Hash only the first chunk of a file."""
    from hashlib import sha256

    with open(path, "rb") as file:
        return sha256(file.read(chunk_size)).hexdigest()


def find_duplicates(
    records: Iterable[FileRecord],
    *,
    partial_hash=partial_sha256,
    full_hash=sha256_file,
) -> list[DuplicateGroup]:
    """Find exact duplicates without full-hashing files that cannot match."""
    size_groups: dict[int, list[FileRecord]] = defaultdict(list)
    for record in records:
        size_groups[record.size].append(record)

    duplicate_groups: list[DuplicateGroup] = []
    for size, candidates in size_groups.items():
        if size == 0:
            for paths in _group_paths(candidates, lambda _: "empty"):
                if len(paths) > 1:
                    duplicate_groups.append(DuplicateGroup(size, "", tuple(paths)))
            continue

        if len(candidates) < 2:
            continue

        partial_groups: dict[str, list[FileRecord]] = defaultdict(list)
        for record in candidates:
            partial_groups[partial_hash(record.path)].append(record)

        for _digest, survivors in partial_groups.items():
            if len(survivors) < 2:
                continue

            full_groups: dict[str, list[FileRecord]] = defaultdict(list)
            for record in survivors:
                full_groups[full_hash(record.path)].append(record)

            for full_digest, matches in full_groups.items():
                if len(matches) > 1:
                    paths = tuple(sorted(record.path for record in matches))
                    duplicate_groups.append(DuplicateGroup(size, full_digest, paths))

    return sorted(duplicate_groups, key=lambda group: (-group.wasted_bytes, group.paths))


def _group_paths(candidates: Iterable[FileRecord], key) -> list[list[str]]:
    grouped: dict[object, list[str]] = defaultdict(list)
    for record in candidates:
        grouped[key(record)].append(record.path)
    return list(grouped.values())


def total_wasted_bytes(groups: Iterable[DuplicateGroup]) -> int:
    return sum(group.wasted_bytes for group in groups)
