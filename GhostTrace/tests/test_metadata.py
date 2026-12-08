from zipfile import ZIP_DEFLATED, ZipFile

from ghosttrace.core.metadata import extract_metadata, extractors, register_extractor


def test_extracts_docx_core_properties(tmp_path):
    document = tmp_path / "report.docx"
    core_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
      xmlns:dc="http://purl.org/dc/elements/1.1/">
      <dc:title>Case Report</dc:title>
      <dc:creator>Arun</dc:creator>
      <dcterms:created xmlns:dcterms="http://purl.org/dc/terms/">2026-12-08T12:00:00Z</dcterms:created>
    </cp:coreProperties>"""
    with ZipFile(document, "w", ZIP_DEFLATED) as archive:
        archive.writestr("docProps/core.xml", core_xml)

    metadata = extract_metadata(document, category="document")

    assert metadata["title"] == "Case Report"
    assert metadata["creator"] == "Arun"
    assert metadata["created"] == "2026-12-08T12:00:00Z"


def test_returns_empty_metadata_for_invalid_zip(tmp_path):
    file_path = tmp_path / "broken.docx"
    file_path.write_bytes(b"not a zip")

    assert extract_metadata(file_path, category="document") == {}


def test_registers_custom_extractor(tmp_path):
    file_path = tmp_path / "custom.inspect"
    file_path.touch()

    @register_extractor(".inspect")
    def inspect_custom(path):
        return {"plugin": path.name}

    try:
        assert extract_metadata(file_path) == {"plugin": "custom.inspect"}
    finally:
        extractors.pop(".inspect", None)


def test_unknown_file_has_no_metadata(tmp_path):
    file_path = tmp_path / "unknown.bin"
    file_path.write_bytes(b"unknown")

    assert extract_metadata(file_path, category="other") == {}


def test_extracts_pillow_exif(tmp_path):
    from PIL import Image

    image_path = tmp_path / "camera.jpg"
    exif = Image.Exif()
    exif[272] = "Test Camera"
    exif[306] = "2026:12:08 12:30:00"
    with Image.new("RGB", (4, 4), "red") as image:
        image.save(image_path, exif=exif)

    metadata = extract_metadata(image_path, category="image")

    assert metadata["camera_model"] == "Test Camera"
    assert metadata["date_modified"] == "2026:12:08 12:30:00"


def test_extracts_pypdf_metadata(tmp_path):
    from pypdf import PdfWriter

    pdf_path = tmp_path / "report.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata(
        {
            "/Author": "Arun",
            "/Creator": "GhostTrace Test",
            "/Title": "Case Report",
        }
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    metadata = extract_metadata(pdf_path, category="document")

    assert metadata["author"] == "Arun"
    assert metadata["creator"] == "GhostTrace Test"
    assert metadata["title"] == "Case Report"


def test_malformed_executable_returns_empty_metadata(tmp_path):
    executable = tmp_path / "fake.exe"
    executable.write_bytes(b"MZfake")

    assert extract_metadata(executable, category="executable") == {}
