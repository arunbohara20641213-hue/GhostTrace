"""Individually testable suspicious-file rules."""

from __future__ import annotations

import math
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ghosttrace.core.filetype import EXTENSION_CATEGORIES
from ghosttrace.core.scanner import FileRecord


@dataclass(frozen=True, slots=True)
class SuspiciousContext:
    record: FileRecord
    detected_type: str = "Unknown"
    category: str = "other"
    sha256: str | None = None
    entropy: float | None = None


@dataclass(frozen=True, slots=True)
class SuspiciousFlag:
    rule: str
    severity: str
    detail: str


def extension_magic_mismatch(context: SuspiciousContext) -> SuspiciousFlag | None:
    declared_category = EXTENSION_CATEGORIES.get(context.record.extension)
    if declared_category is not None and declared_category != context.category:
        return SuspiciousFlag(
            "extension_magic_mismatch",
            "high",
            f"Extension {context.record.extension or '(none)'} indicates {declared_category}, "
            f"but detected content is {context.category}",
        )
    return None


def double_extension(record: FileRecord) -> SuspiciousFlag | None:
    name = record.name.lower()
    executable_extensions = {"exe", "dll", "bat", "cmd", "ps1", "scr", "msi", "com"}
    parts = name.rsplit(".", 2)
    if len(parts) == 3 and parts[-1] in executable_extensions:
        return SuspiciousFlag(
            "double_extension",
            "high",
            "File name contains a document or archive extension before "
            f"an executable suffix: {record.name}",
        )
    return None


def executable_in_risky_location(record: FileRecord) -> SuspiciousFlag | None:
    executable_extensions = {".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".msi"}
    if record.extension not in executable_extensions:
        return None

    parts = [part.lower() for part in Path(record.path).parts]
    risky = [part for part in ("temp", "tmp", "downloads") if part in parts]
    hidden = any(
        part.startswith(".") and part not in {".", ".."} for part in Path(record.path).parts
    )
    if risky or hidden:
        locations = ", ".join(risky) if risky else "hidden directory"
        return SuspiciousFlag(
            "executable_risky_location",
            "high",
            f"Executable found in risky location: {locations}",
        )
    return None


def calculate_entropy(path: str | Path, chunk_size: int = 1024 * 1024) -> float:
    counts: Counter[int] = Counter()
    total = 0
    with open(path, "rb") as file:
        while chunk := file.read(chunk_size):
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def high_entropy(context: SuspiciousContext, threshold: float = 7.5) -> SuspiciousFlag | None:
    entropy = context.entropy
    if entropy is not None and entropy > threshold:
        return SuspiciousFlag(
            "high_entropy",
            "medium",
            f"Entropy {entropy:.2f} exceeds the {threshold:.2f} threshold; "
            "possible packed or encrypted content",
        )
    return None


def timestamp_anomaly(record: FileRecord, now: float | None = None) -> SuspiciousFlag | None:
    timestamp = now if now is not None else time.time()
    timestamps = (record.created, record.modified, record.accessed)
    earliest = 631152000
    for value in timestamps:
        if value is not None and (value > timestamp or value < earliest):
            return SuspiciousFlag(
                "timestamp_anomaly",
                "medium",
                f"Timestamp outside expected range: before 1990 or in the future ({value})",
            )
    if record.created is not None and record.modified < record.created:
        return SuspiciousFlag(
            "timestamp_anomaly",
            "medium",
            f"Modified timestamp {record.modified} is earlier than "
            f"created timestamp {record.created}",
        )
    return None


def hidden_file(record: FileRecord) -> SuspiciousFlag | None:
    if record.is_hidden:
        return SuspiciousFlag(
            "hidden_file", "low", f"Hidden file or hidden-directory entry: {record.name}"
        )
    return None


def zero_byte_file(record: FileRecord) -> SuspiciousFlag | None:
    if record.size == 0:
        return SuspiciousFlag("zero_byte_file", "low", "File contains no data")
    return None


def known_bad_hash(context: SuspiciousContext, known_bad_hashes: set[str]) -> SuspiciousFlag | None:
    digest = (context.sha256 or "").lower()
    if digest and digest in {value.lower() for value in known_bad_hashes}:
        return SuspiciousFlag(
            "known_bad_hash",
            "critical",
            f"SHA-256 matches a user-supplied known-bad hash: {digest}",
        )
    return None


def evaluate_rules(
    context: SuspiciousContext, known_bad_hashes: set[str] | None = None
) -> list[SuspiciousFlag]:
    record = context.record
    rules = (
        extension_magic_mismatch(context),
        double_extension(record),
        executable_in_risky_location(record),
        high_entropy(context),
        timestamp_anomaly(record),
        hidden_file(record),
        zero_byte_file(record),
        known_bad_hash(context, known_bad_hashes or set()),
    )
    return [rule for rule in rules if rule is not None]
