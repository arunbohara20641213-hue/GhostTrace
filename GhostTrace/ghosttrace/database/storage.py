"""SQLite schema and batch persistence."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    root_path TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    file_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    ext TEXT NOT NULL,
    size INTEGER NOT NULL,
    created REAL,
    modified REAL NOT NULL,
    accessed REAL NOT NULL,
    sha256 TEXT,
    detected_type TEXT,
    category TEXT,
    declared_ext_matches INTEGER,
    is_hidden INTEGER NOT NULL DEFAULT 0,
    entropy REAL,
    UNIQUE(scan_id, path)
);

CREATE TABLE IF NOT EXISTS metadata (
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    "key" TEXT NOT NULL,
    value TEXT,
    PRIMARY KEY (file_id, "key")
);

CREATE TABLE IF NOT EXISTS flags (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_errors (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    operation TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_scan_id ON files(scan_id);
CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_size ON files(size);
CREATE INDEX IF NOT EXISTS idx_files_modified ON files(modified);
CREATE INDEX IF NOT EXISTS idx_scan_errors_scan_id ON scan_errors(scan_id);
"""

_FILE_COLUMNS = (
    "scan_id",
    "path",
    "name",
    "ext",
    "size",
    "created",
    "modified",
    "accessed",
    "sha256",
    "detected_type",
    "category",
    "declared_ext_matches",
    "is_hidden",
    "entropy",
)
_FILE_INSERT = "INSERT INTO files ({}) VALUES ({})".format(
    ", ".join(_FILE_COLUMNS), ", ".join("?" for _ in _FILE_COLUMNS)
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class Storage:
    """Own a SQLite connection and provide atomic scan/file batch operations."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA busy_timeout = 5000")
        self.initialize()

    def initialize(self) -> None:
        self.connection.executescript(_SCHEMA)

    def create_scan(self, root_path: str, started_at: str | None = None) -> int:
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO scans (root_path, started_at) VALUES (?, ?)",
                (root_path, started_at or _utc_now()),
            )
        return int(cursor.lastrowid)

    def insert_files(self, scan_id: int, records: Iterable[Mapping[str, Any]]) -> int:
        def values() -> Iterable[tuple[Any, ...]]:
            for record in records:
                row = [scan_id]
                row.extend(record.get(column) for column in _FILE_COLUMNS[1:])
                row[-2] = int(bool(row[-2]))
                match_index = _FILE_COLUMNS.index("declared_ext_matches")
                match = row[match_index]
                row[match_index] = None if match is None else int(bool(match))
                yield tuple(row)

        with self.connection:
            cursor = self.connection.executemany(_FILE_INSERT, values())
        return cursor.rowcount

    def insert_scan_errors(
        self,
        scan_id: int,
        errors: Iterable[tuple[str, str, str]],
    ) -> int:
        with self.connection:
            cursor = self.connection.executemany(
                "INSERT INTO scan_errors (scan_id, path, operation, message) VALUES (?, ?, ?, ?)",
                ((scan_id, path, operation, message) for path, operation, message in errors),
            )
        return cursor.rowcount

    def finish_scan(self, scan_id: int, file_count: int, total_bytes: int) -> None:
        with self.connection:
            cursor = self.connection.execute(
                "UPDATE scans SET finished_at = ?, file_count = ?, total_bytes = ? WHERE id = ?",
                (_utc_now(), file_count, total_bytes, scan_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Unknown scan id: {scan_id}")

    def get_scan_summary(self, scan_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT id, root_path, started_at, finished_at, file_count, total_bytes "
            "FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()

    def latest_scan_id(self, root_path: str) -> int | None:
        row = self.connection.execute(
            "SELECT id FROM scans WHERE root_path = ? ORDER BY id DESC LIMIT 1",
            (root_path,),
        ).fetchone()
        return int(row["id"]) if row else None

    def get_scan_files(self, scan_id: int) -> list[sqlite3.Row]:
        return self.connection.execute(
            "SELECT * FROM files WHERE scan_id = ? ORDER BY path",
            (scan_id,),
        ).fetchall()

    def insert_metadata(self, file_id: int, values: Mapping[str, str]) -> int:
        with self.connection:
            cursor = self.connection.executemany(
                'INSERT OR REPLACE INTO metadata (file_id, "key", value) VALUES (?, ?, ?)',
                ((file_id, key, value) for key, value in values.items()),
            )
        return cursor.rowcount

    def insert_flags(self, file_id: int, values: Iterable[tuple[str, str, str]]) -> int:
        with self.connection:
            cursor = self.connection.executemany(
                "INSERT INTO flags (file_id, rule, severity, detail) VALUES (?, ?, ?, ?)",
                ((file_id, rule, severity, detail) for rule, severity, detail in values),
            )
        return cursor.rowcount

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
        self.close()
