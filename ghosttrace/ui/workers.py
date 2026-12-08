"""Background workers for the desktop interface."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from ghosttrace.core.filetype import detect_file_type
from ghosttrace.core.hasher import sha256_file
from ghosttrace.core.scanner import ScanError, scan_files
from ghosttrace.database.storage import Storage


class ScanWorker(QObject):
    """Run one core scan outside the Qt UI thread."""

    progress = Signal(int, str)
    error = Signal(str)
    finished = Signal(int, int, int)

    def __init__(self, root: str | os.PathLike[str], database: str | os.PathLike[str]):
        super().__init__()
        self.root = Path(root).expanduser().resolve()
        self.database = Path(database).expanduser()

    def run(self) -> None:
        try:
            with Storage(self.database) as storage:
                scan_id = storage.create_scan(os.fspath(self.root))
                file_count = 0
                total_bytes = 0
                batch: list[dict] = []

                def record_error(scan_error: ScanError) -> None:
                    message = f"{scan_error.operation}: {scan_error.path}: {scan_error.message}"
                    self.error.emit(message)

                for record in scan_files(self.root, record_error):
                    file_count += 1
                    total_bytes += record.size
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
                    except OSError as scan_error:
                        record_error(ScanError(record.path, "filetype", str(scan_error)))
                    try:
                        row["sha256"] = sha256_file(record.path)
                    except OSError as scan_error:
                        record_error(ScanError(record.path, "hash", str(scan_error)))

                    batch.append(row)
                    self.progress.emit(file_count, record.path)
                    if len(batch) >= 1000:
                        storage.insert_files(scan_id, batch)
                        batch.clear()

                if batch:
                    storage.insert_files(scan_id, batch)
                storage.finish_scan(scan_id, file_count, total_bytes)
                self.finished.emit(scan_id, file_count, total_bytes)
        except (OSError, ValueError) as scan_error:
            self.error.emit(str(scan_error))
            self.finished.emit(0, 0, 0)
