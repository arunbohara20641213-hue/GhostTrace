"""Command-line interface for GhostTrace."""

from __future__ import annotations

import argparse
import hashlib
import os
import sqlite3
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from ghosttrace import __version__
from ghosttrace.core.diff import FileFingerprint, compare_scans, should_rehash
from ghosttrace.core.duplicates import find_duplicates
from ghosttrace.core.filetype import detect_file_type
from ghosttrace.core.hasher import sha256_file
from ghosttrace.core.metadata import extract_metadata
from ghosttrace.core.scanner import FileRecord, ScanError, scan_files
from ghosttrace.core.suspicious import (
    SuspiciousContext,
    calculate_entropy,
    evaluate_rules,
)
from ghosttrace.core.timeline import modified_before_created, query_timeline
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
    previous: sqlite3.Row | None = None,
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
        reuse = False
        if previous is not None:
            previous_fingerprint = FileFingerprint(
                path=str(previous["path"]),
                size=int(previous["size"]),
                mtime=float(previous["modified"]),
                sha256=previous["sha256"],
            )
            current_fingerprint = FileFingerprint(
                path=record.path,
                size=record.size,
                mtime=record.modified,
            )
            reuse = not should_rehash(previous_fingerprint, current_fingerprint)
        if reuse:
            row["sha256"] = previous["sha256"]
            row["entropy"] = previous["entropy"]
        else:
            row["sha256"] = sha256_file(record.path)
            row["entropy"] = calculate_entropy(record.path)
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


def _persist_analysis(storage: Storage, scan_id: int, rows: list[dict[str, Any]]) -> None:
    for row in rows:
        file_row = storage.connection.execute(
            "SELECT id FROM files WHERE scan_id = ? AND path = ?",
            (scan_id, row["path"]),
        ).fetchone()
        if file_row is None:
            continue

        file_id = int(file_row["id"])
        metadata = extract_metadata(
            row["path"],
            category=str(row["category"]),
            detected_type=str(row["detected_type"]),
        )
        if metadata:
            storage.insert_metadata(file_id, metadata)

        record = FileRecord(
            path=row["path"],
            name=row["name"],
            extension=row["ext"],
            size=int(row["size"]),
            created=row["created"],
            modified=float(row["modified"]),
            accessed=float(row["accessed"]),
            is_hidden=bool(row["is_hidden"]),
        )
        context = SuspiciousContext(
            record=record,
            detected_type=str(row["detected_type"]),
            category=str(row["category"]),
            sha256=row["sha256"],
            entropy=row["entropy"],
        )
        flags = [(flag.rule, flag.severity, flag.detail) for flag in evaluate_rules(context)]
        if flags:
            storage.insert_flags(file_id, flags)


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
            previous_scan_id = storage.latest_scan_id(os.fspath(root))
            previous_files = (
                {str(row["path"]): row for row in storage.get_scan_files(previous_scan_id)}
                if previous_scan_id is not None
                else {}
            )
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
                    file_batch.append(
                        _file_row(record, record_error, previous_files.get(record.path))
                    )
                    if len(file_batch) >= BATCH_SIZE:
                        storage.insert_files(scan_id, file_batch)
                        _persist_analysis(storage, scan_id, file_batch)
                        file_batch.clear()
                if file_batch:
                    storage.insert_files(scan_id, file_batch)
                    _persist_analysis(storage, scan_id, file_batch)
                if error_batch:
                    storage.insert_scan_errors(scan_id, error_batch)
                storage.finish_scan(scan_id, file_count, total_bytes)
            except OSError as error:
                record_error(ScanError(os.fspath(root), "scan", str(error)))
                if file_batch:
                    storage.insert_files(scan_id, file_batch)
                    _persist_analysis(storage, scan_id, file_batch)
                if error_batch:
                    storage.insert_scan_errors(scan_id, error_batch)
                storage.finish_scan(scan_id, file_count, total_bytes)

        _print_summary(scan_id, root, file_count, total_bytes, error_count)
        return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _dupes(database: Path, scan_id: int | None) -> int:
    try:
        with Storage(database) as storage:
            resolved_id = (
                scan_id
                or storage.connection.execute(
                    "SELECT id FROM scans ORDER BY id DESC LIMIT 1"
                ).fetchone()
            )
            if isinstance(resolved_id, sqlite3.Row):
                resolved_id = int(resolved_id["id"])
            if resolved_id is None:
                print("error: no scans found", file=sys.stderr)
                return 1

            records = []
            for row in storage.get_scan_files(int(resolved_id)):
                records.append(
                    FileRecord(
                        path=row["path"],
                        name=row["name"],
                        extension=row["ext"],
                        size=int(row["size"]),
                        created=row["created"],
                        modified=float(row["modified"]),
                        accessed=float(row["accessed"]),
                        is_hidden=bool(row["is_hidden"]),
                    )
                )

        groups = find_duplicates(records)
        print("SHA-256 | Size | Wasted | Paths")
        for group in groups:
            print(
                f"{group.sha256 or '(empty)'} | {_format_bytes(group.size)} | "
                f"{_format_bytes(group.wasted_bytes)} | {'; '.join(group.paths)}"
            )
        return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _timeline(
    database: Path,
    scan_id: int | None,
    bucket: str,
    start: float | None,
    end: float | None,
) -> int:
    try:
        with Storage(database) as storage:
            resolved_id = scan_id
            if resolved_id is None:
                row = storage.connection.execute(
                    "SELECT id FROM scans ORDER BY id DESC LIMIT 1"
                ).fetchone()
                resolved_id = int(row["id"]) if row else None
            if resolved_id is None:
                print("error: no scans found", file=sys.stderr)
                return 1

            entries = query_timeline(
                storage.connection,
                resolved_id,
                start=start,
                end=end,
                bucket=bucket,
            )
            anomalies = modified_before_created(storage.connection, resolved_id)

        print("Bucket | Files | Total size")
        for entry in entries:
            print(f"{entry.bucket} | {entry.file_count} | {_format_bytes(entry.total_bytes)}")
        if anomalies:
            print("Modified-before-created anomalies:")
            for row in anomalies:
                print(f"{row['path']} | created={row['created']} | modified={row['modified']}")
        return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _diff(database: Path, scan1: int, scan2: int) -> int:
    try:
        with Storage(database) as storage:
            diff = compare_scans(storage, scan1, scan2)
        print(f"Added ({len(diff.added)}):")
        for path in diff.added:
            print(f"  {path}")
        print(f"Removed ({len(diff.removed)}):")
        for path in diff.removed:
            print(f"  {path}")
        print(f"Modified ({len(diff.modified)}):")
        for path in diff.modified:
            print(f"  {path}")
        return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _report(
    database: Path,
    scan_id: int | None,
    case_name: str,
    output: Path,
    pdf_output: Path | None = None,
) -> int:
    try:
        with Storage(database) as storage:
            resolved_id = scan_id
            if resolved_id is None:
                row = storage.connection.execute(
                    "SELECT id FROM scans ORDER BY id DESC LIMIT 1"
                ).fetchone()
                resolved_id = int(row["id"]) if row else None
            if resolved_id is None:
                print("error: no scans found", file=sys.stderr)
                return 1

        from ghosttrace.reports.builder import build_html_report

        build_html_report(
            database,
            resolved_id,
            case_name=case_name,
            output_path=output,
        )
        print(f"Report: {output}")
        file_digest = hashlib.sha256(output.read_bytes()).hexdigest()
        print(f"Report file SHA-256: {file_digest}")
        if pdf_output is not None:
            from ghosttrace.reports.pdf import html_file_to_pdf

            pdf_path = html_file_to_pdf(output, pdf_output)
            print(f"PDF: {pdf_path}")
        return 0
    except (ImportError, OSError, sqlite3.Error, ValueError) as error:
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

    dupes_parser = commands.add_parser("dupes", help="find duplicate files in a scan")
    dupes_parser.add_argument("scan_id", nargs="?", type=int)
    dupes_parser.add_argument("--db", type=Path, default=default_database_path())

    timeline_parser = commands.add_parser("timeline", help="show file activity by time bucket")
    timeline_parser.add_argument("scan_id", nargs="?", type=int)
    timeline_parser.add_argument("--db", type=Path, default=default_database_path())
    timeline_parser.add_argument("--bucket", choices=("hour", "day"), default="day")
    timeline_parser.add_argument("--start", type=float)
    timeline_parser.add_argument("--end", type=float)

    diff_parser = commands.add_parser("diff", help="compare two saved scans")
    diff_parser.add_argument("scan1", type=int)
    diff_parser.add_argument("scan2", type=int)
    diff_parser.add_argument("--db", type=Path, default=default_database_path())

    report_parser = commands.add_parser("report", help="build an HTML investigation report")
    report_parser.add_argument("scan_id", nargs="?", type=int)
    report_parser.add_argument("--case-name", default="GhostTrace Investigation")
    report_parser.add_argument("--output", type=Path, default=Path("ghosttrace-report.html"))
    report_parser.add_argument("--pdf", type=Path)
    report_parser.add_argument("--db", type=Path, default=default_database_path())
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args.folder.expanduser(), args.db.expanduser())
    if args.command == "dupes":
        return _dupes(args.db.expanduser(), args.scan_id)
    if args.command == "timeline":
        return _timeline(
            args.db.expanduser(),
            args.scan_id,
            args.bucket,
            args.start,
            args.end,
        )
    if args.command == "diff":
        return _diff(args.db.expanduser(), args.scan1, args.scan2)
    if args.command == "report":
        return _report(
            args.db.expanduser(),
            args.scan_id,
            args.case_name,
            args.output.expanduser(),
            args.pdf.expanduser() if args.pdf is not None else None,
        )
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
