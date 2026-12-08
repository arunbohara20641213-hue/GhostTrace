import time

from ghosttrace.core.scanner import FileRecord
from ghosttrace.core.suspicious import (
    SuspiciousContext,
    calculate_entropy,
    double_extension,
    executable_in_risky_location,
    extension_magic_mismatch,
    hidden_file,
    high_entropy,
    known_bad_hash,
    timestamp_anomaly,
    zero_byte_file,
)


def record(path="C:/Evidence/report.txt", size=10, created=None, modified=1.0, hidden=False):
    return FileRecord(
        path=path,
        name=path.rsplit("/", 1)[-1],
        extension="." + path.rsplit(".", 1)[-1].lower() if "." in path else "",
        size=size,
        created=created,
        modified=modified,
        accessed=modified,
        is_hidden=hidden,
    )


def test_extension_magic_mismatch():
    context = SuspiciousContext(
        record("C:/Evidence/invoice.jpg", 10), "Windows PE executable", "executable"
    )

    flag = extension_magic_mismatch(context)

    assert flag is not None
    assert flag.rule == "extension_magic_mismatch"


def test_double_extension():
    flag = double_extension(record("C:/Evidence/invoice.pdf.exe", 10))

    assert flag is not None
    assert flag.rule == "double_extension"


def test_executable_in_temp_hidden_or_downloads(tmp_path):
    temp_record = record(str(tmp_path / "Temp" / "tool.exe"), 10)
    hidden_record = record(str(tmp_path / ".hidden" / "tool.exe"), 10)

    assert executable_in_risky_location(temp_record) is not None
    assert executable_in_risky_location(hidden_record) is not None


def test_high_entropy_calculation(tmp_path):
    noisy = tmp_path / "noisy.bin"
    noisy.write_bytes(bytes(range(256)) * 16)

    entropy = calculate_entropy(noisy)

    assert entropy > 7.9
    assert high_entropy(SuspiciousContext(record(str(noisy), 4096), entropy=entropy)) is not None


def test_timestamp_before_1990_future_and_modified_before_created():
    old = record("C:/Evidence/old.txt", 10, created=1.0, modified=1.0)
    future = record("C:/Evidence/future.txt", 10, created=time.time() + 86400)
    reversed_dates = record(
        "C:/Evidence/reversed.txt", 10, created=2_000_000_000, modified=1_000_000_000
    )

    assert timestamp_anomaly(old) is not None
    assert timestamp_anomaly(future) is not None
    assert timestamp_anomaly(reversed_dates) is not None


def test_hidden_and_zero_byte_rules():
    hidden = record("C:/Evidence/.hidden", 0, hidden=True)

    assert hidden_file(hidden) is not None
    assert zero_byte_file(hidden) is not None


def test_known_bad_hash():
    context = SuspiciousContext(record(), sha256="ABCDEF")

    flag = known_bad_hash(context, {"abcdef"})

    assert flag is not None
    assert flag.severity == "critical"
