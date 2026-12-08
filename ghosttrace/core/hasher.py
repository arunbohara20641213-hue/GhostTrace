"""Streaming file hashing."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path

CHUNK_SIZE = 1024 * 1024
ProgressCallback = Callable[[int, int], None]


def sha256_file(
    path: str | Path,
    progress_callback: ProgressCallback | None = None,
    chunk_size: int = CHUNK_SIZE,
) -> str:
    """Return a file's SHA-256 digest while reading at most *chunk_size* bytes at once."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    file_path = Path(path)
    total_bytes = file_path.stat().st_size
    bytes_read = 0
    digest = hashlib.sha256()

    with file_path.open("rb") as file:
        while chunk := file.read(chunk_size):
            digest.update(chunk)
            bytes_read += len(chunk)
            if progress_callback is not None:
                progress_callback(bytes_read, total_bytes)

    if progress_callback is not None and total_bytes == 0:
        progress_callback(0, 0)
    return digest.hexdigest()
