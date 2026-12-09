from pathlib import Path


def test_html_report_contains_required_sections(tmp_path):
    from ghosttrace.database.storage import Storage
    from ghosttrace.reports.builder import (
        REPORT_HASH_PLACEHOLDER,
        build_html_report,
        report_integrity_hash,
        verify_report_integrity,
    )

    database = tmp_path / "report.sqlite3"
    output = tmp_path / "case-report.html"
    with Storage(database) as storage:
        scan_id = storage.create_scan("C:/Evidence")
        storage.finish_scan(scan_id, 1, 42)
        storage.insert_files(
            scan_id,
            [
                {
                    "path": "C:/Evidence/invoice.pdf.exe",
                    "name": "invoice.pdf.exe",
                    "ext": ".exe",
                    "size": 42,
                    "created": None,
                    "modified": 1765224000.0,
                    "accessed": 1765224000.0,
                    "sha256": "abc",
                    "detected_type": "Windows PE executable",
                    "category": "executable",
                    "declared_ext_matches": False,
                    "is_hidden": False,
                    "entropy": 7.8,
                }
            ],
        )
        file_id = storage.connection.execute(
            "SELECT id FROM files WHERE scan_id = ?", (scan_id,)
        ).fetchone()["id"]
        storage.insert_flags(
            file_id,
            [("double_extension", "high", "Suspicious executable suffix")],
        )

    report = build_html_report(database, scan_id, case_name="Example Case", output_path=output)

    assert output.read_text(encoding="utf-8") == report
    assert "Example Case" in report
    assert "C:/Evidence" in report
    assert "0.3.0" in report
    assert "invoice.pdf.exe" in report
    assert "double_extension" in report
    assert "Plotly" in report or "plotly" in report
    assert REPORT_HASH_PLACEHOLDER not in report

    digest = report_integrity_hash(report)
    assert len(digest) == 64
    assert verify_report_integrity(report) == digest
    assert verify_report_integrity(report.replace(digest[:8], "00000000", 1)) is None


def test_report_rejects_unknown_scan(tmp_path):
    from ghosttrace.reports.builder import build_html_report

    database = tmp_path / "missing.sqlite3"
    try:
        build_html_report(database, 999, case_name="Missing")
    except ValueError as error:
        assert "Unknown scan id" in str(error)
    else:
        raise AssertionError("unknown scan should fail")


def test_reports_optional_extra_declared():
    import tomllib

    workspace = Path(__file__).resolve().parents[1]
    project = tomllib.loads((workspace / "pyproject.toml").read_text(encoding="utf-8"))

    reports_extra = project["project"]["optional-dependencies"]["reports"]
    assert any("jinja2" in dependency.lower() for dependency in reports_extra)
