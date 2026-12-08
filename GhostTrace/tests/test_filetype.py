from ghosttrace.core.filetype import classify_header, detect_file_type


def test_detects_executable_renamed_as_jpeg(tmp_path):
    header = bytearray(256)
    header[:2] = b"MZ"
    header[0x3C:0x40] = (128).to_bytes(4, "little")
    header[128:132] = b"PE\0\0"
    renamed_file = tmp_path / "invoice.jpg"
    renamed_file.write_bytes(header)

    result = detect_file_type(renamed_file)

    assert result.detected_type == "Windows PE executable"
    assert result.category == "executable"
    assert result.declared_ext_matches is False


def test_signature_and_extension_aliases():
    result = classify_header(b"\xff\xd8\xff\xe0", ".jpeg")

    assert result.detected_type == "JPEG image"
    assert result.category == "image"
    assert result.declared_ext_matches is True


def test_unknown_signature_keeps_known_extension_category():
    result = classify_header(b"not a recognizable header", ".pdf")

    assert result.detected_type == "Unknown"
    assert result.category == "document"
    assert result.declared_ext_matches is None
