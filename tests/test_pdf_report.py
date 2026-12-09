from pathlib import Path


def test_pdf_export_requires_existing_html(tmp_path):
    from ghosttrace.reports.pdf import html_file_to_pdf

    missing = tmp_path / "missing.html"
    try:
        html_file_to_pdf(missing, tmp_path / "missing.pdf")
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("missing HTML should fail")


def test_pdf_module_isolated_from_core(tmp_path):
    workspace = Path(__file__).resolve().parents[1]
    core_files = list((workspace / "ghosttrace" / "core").glob("*.py"))

    assert all("reports.pdf" not in path.read_text(encoding="utf-8") for path in core_files)


def test_pdf_export_creates_file_offscreen(tmp_path, monkeypatch):
    pytest = __import__("pytest")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    html = tmp_path / "report.html"
    html.write_text("<!doctype html><title>Case</title><h1>Test Report</h1>", encoding="utf-8")

    try:
        from ghosttrace.reports.pdf import html_file_to_pdf

        pdf = html_file_to_pdf(html, tmp_path / "report.pdf", timeout_ms=30_000)
    except RuntimeError as error:
        pytest.skip(f"Qt WebEngine is unavailable in this environment: {error}")

    assert pdf.is_file()
    assert pdf.stat().st_size > 0
