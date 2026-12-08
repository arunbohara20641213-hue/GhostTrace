"""Plugin-style metadata extraction."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from zipfile import BadZipFile, ZipFile

Extractor = Callable[[str | Path], dict[str, str]]
extractors: dict[str, Extractor] = {}


def register_extractor(category: str) -> Callable[[Extractor], Extractor]:
    def decorator(extractor: Extractor) -> Extractor:
        extractors[category.lower()] = extractor
        return extractor

    return decorator


def extract_metadata(
    path: str | Path,
    *,
    category: str = "",
    detected_type: str = "",
) -> dict[str, str]:
    file_path = Path(path)
    keys: Iterable[str] = (
        category.lower(),
        detected_type.lower(),
        file_path.suffix.lower(),
    )
    for key in keys:
        extractor = extractors.get(key)
        if extractor is not None:
            return extractor(file_path)

    suffix = file_path.suffix.lower()
    if suffix in {".docx", ".xlsx", ".pptx"}:
        return extract_office_properties(file_path)
    if suffix in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".gif"}:
        return extract_image_metadata(file_path)
    if suffix == ".pdf":
        return extract_pdf_metadata(file_path)
    if suffix in {".exe", ".dll", ".sys"}:
        return extract_pe_metadata(file_path)
    return {}


@register_extractor("image")
def extract_image_metadata(path: str | Path) -> dict[str, str]:
    try:
        from PIL import Image
        from PIL.ExifTags import GPS, Base
    except ImportError:
        return {}

    result: dict[str, str] = {}
    try:
        with Image.open(path) as image:
            exif = image.getexif()
            tag_names = {
                getattr(Base, "Make", 271): "camera_make",
                getattr(Base, "Model", 272): "camera_model",
                getattr(Base, "DateTimeOriginal", 36867): "date_original",
                getattr(Base, "DateTimeDigitized", 36868): "date_digitized",
                getattr(Base, "DateTime", 306): "date_modified",
            }
            for tag_id, name in tag_names.items():
                value = exif.get(tag_id)
                if value:
                    result[name] = str(value)

            gps_ifd = getattr(GPS, "GPSInfo", 34853)
            gps = exif.get_ifd(gps_ifd) if hasattr(exif, "get_ifd") else {}
            if gps:
                result["gps"] = str(gps)
    except (OSError, ValueError, TypeError):
        return {}
    return result


@register_extractor("document")
def extract_document_metadata(path: str | Path) -> dict[str, str]:
    suffix = Path(path).suffix.lower()
    if suffix == ".pdf":
        return extract_pdf_metadata(path)
    if suffix in {".docx", ".xlsx", ".pptx"}:
        return extract_office_properties(path)
    return {}


@register_extractor("pdf")
def extract_pdf_metadata(path: str | Path) -> dict[str, str]:
    try:
        from pypdf import PdfReader
    except ImportError:
        return {}

    try:
        reader = PdfReader(str(path))
        metadata = reader.metadata
        if not metadata:
            return {}
        mapping = {
            "/Author": "author",
            "/Creator": "creator",
            "/CreationDate": "creation_date",
            "/ModDate": "modified_date",
            "/Title": "title",
            "/Subject": "subject",
        }
        return {
            name: str(metadata[key])
            for key, name in mapping.items()
            if key in metadata and metadata[key]
        }
    except (OSError, ValueError):
        return {}


@register_extractor("office")
@register_extractor(".docx")
@register_extractor(".xlsx")
@register_extractor(".pptx")
def extract_office_properties(path: str | Path) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        with ZipFile(path) as archive:
            core_xml = archive.read("docProps/core.xml")
    except (BadZipFile, KeyError, OSError):
        return {}

    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(core_xml)
    except ET.ParseError:
        return {}

    names = {
        "creator": "creator",
        "lastModifiedBy": "last_modified_by",
        "created": "created",
        "modified": "modified",
        "title": "title",
        "subject": "subject",
    }
    for element in root.iter():
        local_name = element.tag.rsplit("}", 1)[-1]
        if local_name in names and element.text:
            result[names[local_name]] = element.text
    return result


@register_extractor("executable")
@register_extractor(".exe")
@register_extractor(".dll")
@register_extractor(".sys")
def extract_pe_metadata(path: str | Path) -> dict[str, str]:
    try:
        import pefile
    except ImportError:
        return {}

    try:
        executable = pefile.PE(str(path), fast_load=True)
        return {
            "timestamp": str(executable.FILE_HEADER.TimeDateStamp),
            "machine": str(executable.FILE_HEADER.Machine),
            "sections": str(len(executable.sections)),
        }
    except (OSError, pefile.PEFormatError):
        return {}
