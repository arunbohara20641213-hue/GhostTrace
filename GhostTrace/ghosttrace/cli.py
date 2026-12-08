"""Command-line interface for GhostTrace."""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from ghosttrace import __version__
from ghosttrace.core.filetype import detect_file_type
from ghosttrace.core.hasher import sha256_file
from ghosttrace.core.scanner import ScanError, scan_files
from ghosttrace.database.storage import Storage

BATCH_SIZE = 1000
ERROR_BATCH_SIZE = 500


def default_database_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "GhostTrace" / "ghosttrace.sqlite3"


def _file_row(
    record: Any,
    on_error: Callable[[ScanError], None],
) -> dict[str, Any]:
    row = {
        "path": record.path,
        "name": record.name,
        "ext": record.extension,
        "size": record.size,
        "created": record.created,
        "modified": record.modified,
        "accessed": record.accessed,
        "sha256": None,
        "detected_type": "Unknown",
        "category": "other",
        "declared_ext_matches": None,
        "is_hidden": record.is_hidden,
        "entropy": None,
    }
    try:
        detected = detect_file_type(record.path)
        row.update(
            detected_type=detected.detected_type,
            category=detected.category,
            declared_ext_matches=detected.declared_ext_matches,
        )
    except OSError as error:
        on_error(ScanError(record.path, "filetype", str(error)))
    try:
        row["sha256"] = sha256_file(record.path)
    except OSError as error:
        on_error(ScanError(record.path, "hash", str(error)))
    return row


def _format_bytes(size: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{size} B"
        value /= 1024
    return f"{size} B"


def _print_summary(
    scan_id: int, root: Path, file_count: int, total_bytes: int, errors: int
) -> None:
    rows = (
        ("Scan", str(scan_id)),
        ("Root", str(root)),
        ("Files", str(file_count)),
        ("Total size", _format_bytes(total_bytes)),
        ("Errors", str(errors)),
    )
    label_width = max(len(label) for label, _ in rows)
    value_width = max(len(value) for _, value in rows)
    border = f"+-{'-' * (label_width + 2)}-+-{'-' * (value_width + 2)}-+"
    print(border)
    for label, value in rows:
        print(f"| {label:<{label_width}} | {value:<{value_width}} |")
    print(border)


def _scan(root: Path, database: Path) -> int:
    if not root.is_dir():
        print(f"error: scan root is not a directory: {root}", file=sys.stderr)
        return 2
    root = root.resolve()

    try:
        with Storage(database) as storage:
            scan_id = storage.create_scan(os.fspath(root))
            file_count = 0
            total_bytes = 0
            error_count = 0
            file_batch: list[dict[str, Any]] = []
            error_batch: list[tuple[str, str, str]] = []

            def record_error(error: ScanError) -> None:
                nonlocal error_count
                error_count += 1
                error_batch.append((error.path, error.operation, error.message))
                if len(error_batch) >= ERROR_BATCH_SIZE:
                    storage.insert_scan_errors(scan_id, error_batch)
                    error_batch.clear()

            try:
                for record in scan_files(root, record_error):
                    file_count += 1
                    total_bytes += record.size
                    file_batch.append(_file_row(record, record_error))
                    if len(file_batch) >= BATCH_SIZE:
                        storage.insert_files(scan_id, file_batch)
                        file_batch.clear()
                if file_batch:
                    storage.insert_files(scan_id, file_batch)
                if error_batch:
                    storage.insert_scan_errors(scan_id, error_batch)
                storage.finish_scan(scan_id, file_count, total_bytes)
            except OSError as error:
                record_error(ScanError(os.fspath(root), "scan", str(error)))
                if file_batch:
                    storage.insert_files(scan_id, file_batch)
                if error_batch:
                    storage.insert_scan_errors(scan_id, error_batch)
                storage.finish_scan(scan_id, file_count, total_bytes)

        _print_summary(scan_id, root, file_count, total_bytes, error_count)
        return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghosttrace", description="Offline file investigation toolkit"
    )
    parser.add_argument("--version", action="version", version=f"GhostTrace {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="scan a folder and save its inventory")
    scan_parser.add_argument("folder", type=Path, help="folder to scan")
    scan_parser.add_argument(
        "--db", type=Path, default=default_database_path(), help="SQLite database path"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args.folder.expanduser(), args.db.expanduser())
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
