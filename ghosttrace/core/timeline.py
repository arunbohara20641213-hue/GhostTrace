"""File activity timeline queries and buckets."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass(frozen=True, slots=True)
class TimelineEntry:
    bucket: str
    file_count: int
    total_bytes: int


def query_timeline(
    connection: sqlite3.Connection,
    scan_id: int,
    *,
    start: float | None = None,
    end: float | None = None,
    bucket: str = "day",
) -> list[TimelineEntry]:
    if bucket not in {"hour", "day"}:
        raise ValueError("bucket must be 'hour' or 'day'")

    clauses = ["scan_id = ?"]
    parameters: list[object] = [scan_id]
    if start is not None:
        clauses.append("modified >= ?")
        parameters.append(start)
    if end is not None:
        clauses.append("modified <= ?")
        parameters.append(end)

    rows = connection.execute(
        "SELECT modified, size FROM files WHERE " + " AND ".join(clauses),
        parameters,
    ).fetchall()

    totals: dict[str, list[int]] = {}
    for row in rows:
        timestamp = float(row["modified"] if isinstance(row, sqlite3.Row) else row[0])
        size = int(row["size"] if isinstance(row, sqlite3.Row) else row[1])
        dt = datetime.fromtimestamp(timestamp, UTC)
        key = dt.strftime("%Y-%m-%dT%H:00:00Z") if bucket == "hour" else dt.strftime("%Y-%m-%d")
        bucket_totals = totals.setdefault(key, [0, 0])
        bucket_totals[0] += 1
        bucket_totals[1] += size

    return [TimelineEntry(key, values[0], values[1]) for key, values in sorted(totals.items())]


def modified_before_created(connection: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        "SELECT path, name, created, modified FROM files "
        "WHERE scan_id = ? AND created IS NOT NULL AND modified < created "
        "ORDER BY modified",
        (scan_id,),
    ).fetchall()
