"""Magic-byte file identification and extension-based categorization."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class FileType:
    detected_type: str
    category: str
    declared_ext_matches: bool | None


EXTENSION_CATEGORIES = {
    ".7z": "archive",
    ".apk": "archive",
    ".bmp": "image",
    ".com": "executable",
    ".doc": "document",
    ".docx": "document",
    ".dll": "executable",
    ".elf": "executable",
    ".exe": "executable",
    ".gif": "image",
    ".gz": "archive",
    ".jpeg": "image",
    ".jpg": "image",
    ".pdf": "document",
    ".png": "image",
    ".pptx": "document",
    ".rar": "archive",
    ".so": "executable",
    ".sys": "executable",
    ".tif": "image",
    ".tiff": "image",
    ".xlsx": "document",
    ".zip": "archive",
}

_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image", {".png"}),
    (b"\xff\xd8\xff", "JPEG image", "image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF image", "image", {".gif"}),
    (b"GIF89a", "GIF image", "image", {".gif"}),
    (b"%PDF-", "PDF document", "document", {".pdf"}),
    (b"PK\x03\x04", "ZIP archive", "archive", {".zip", ".docx", ".xlsx", ".pptx", ".apk"}),
    (b"PK\x05\x06", "ZIP archive", "archive", {".zip", ".docx", ".xlsx", ".pptx", ".apk"}),
    (b"PK\x07\x08", "ZIP archive", "archive", {".zip", ".docx", ".xlsx", ".pptx", ".apk"}),
    (b"Rar!\x1a\x07", "RAR archive", "archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive", {".7z"}),
    (b"\x1f\x8b", "GZIP archive", "archive", {".gz"}),
    (b"\x7fELF", "ELF executable", "executable", {".elf", ".so"}),
    (b"BM", "BMP image", "image", {".bmp"}),
)


def classify_header(header: bytes, extension: str = "") -> FileType:
    """Classify a file from its leading bytes and compare its extension."""
    normalized_extension = extension.lower()
    for signature, detected_type, category, matching_extensions in _SIGNATURES:
        if header.startswith(signature):
            return FileType(
                detected_type,
                category,
                normalized_extension in matching_extensions if normalized_extension else None,
            )

    if header.startswith(b"MZ"):
        pe_offset = int.from_bytes(header[0x3C:0x40], "little") if len(header) >= 0x40 else -1
        is_pe = pe_offset >= 0 and header[pe_offset : pe_offset + 4] == b"PE\0\0"
        detected_type = "Windows PE executable" if is_pe else "DOS executable"
        return FileType(
            detected_type,
            "executable",
            normalized_extension in {".exe", ".dll", ".sys"} if normalized_extension else None,
        )

    category = EXTENSION_CATEGORIES.get(normalized_extension, "other")
    return FileType("Unknown", category, None)


def detect_file_type(path: str | Path) -> FileType:
    """Read a small header and classify the file without loading it all."""
    file_path = Path(path)
    with file_path.open("rb") as file:
        header = file.read(4096)
    return classify_header(header, file_path.suffix)
