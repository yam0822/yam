"""Work out what a blob of bytes really is, from its content only."""

from __future__ import annotations

from typing import NamedTuple, Optional


class Kind(NamedTuple):
    name: str      # "PNG image"
    category: str  # matches a cheatsheet: image, archive, text, ...
    ext: str


# (offset, magic, kind). Magics of 3+ bytes are trusted as proof that a decode
# worked; anything shorter turns up in random data too often.
_SIGNATURES = [
    (0, b"\x89PNG\r\n\x1a\n", Kind("PNG image", "image", "png")),
    (0, b"\xff\xd8\xff", Kind("JPEG image", "image", "jpg")),
    (0, b"GIF87a", Kind("GIF image", "image", "gif")),
    (0, b"GIF89a", Kind("GIF image", "image", "gif")),
    (0, b"II*\x00", Kind("TIFF image", "image", "tif")),
    (0, b"MM\x00*", Kind("TIFF image", "image", "tif")),
    (0, b"%PDF-", Kind("PDF document", "pdf", "pdf")),
    (0, b"\x7fELF", Kind("ELF executable", "executable", "elf")),
    (0, b"\xcf\xfa\xed\xfe", Kind("Mach-O executable", "executable", "macho")),
    (0, b"\xce\xfa\xed\xfe", Kind("Mach-O executable", "executable", "macho")),
    (0, b"\xd4\xc3\xb2\xa1", Kind("PCAP capture", "pcap", "pcap")),
    (0, b"\xa1\xb2\xc3\xd4", Kind("PCAP capture", "pcap", "pcap")),
    (0, b"\x4d\x3c\xb2\xa1", Kind("PCAP capture", "pcap", "pcap")),
    (0, b"\xa1\xb2\x3c\x4d", Kind("PCAP capture", "pcap", "pcap")),
    (0, b"\x0a\x0d\x0d\x0a", Kind("PCAPNG capture", "pcap", "pcapng")),
    (0, b"\x1f\x8b\x08", Kind("gzip data", "compressed", "gz")),
    (0, b"BZh", Kind("bzip2 data", "compressed", "bz2")),
    (0, b"\xfd7zXZ\x00", Kind("xz data", "compressed", "xz")),
    (0, b"\x28\xb5\x2f\xfd", Kind("Zstandard data", "compressed", "zst")),
    (0, b"PK\x03\x04", Kind("ZIP archive", "archive", "zip")),
    (0, b"PK\x05\x06", Kind("ZIP archive (empty)", "archive", "zip")),
    (0, b"7z\xbc\xaf\x27\x1c", Kind("7-Zip archive", "archive", "7z")),
    (0, b"Rar!\x1a\x07", Kind("RAR archive", "archive", "rar")),
    (257, b"ustar", Kind("tar archive", "archive", "tar")),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", Kind("Office document (legacy)", "office", "doc")),
    (0, b"ID3", Kind("MP3 audio", "media", "mp3")),
    (0, b"OggS", Kind("Ogg media", "media", "ogg")),
    (0, b"fLaC", Kind("FLAC audio", "media", "flac")),
    (0, b"\x1aE\xdf\xa3", Kind("Matroska/WebM video", "media", "mkv")),
    (4, b"ftyp", Kind("MP4/QuickTime media", "media", "mp4")),
    (0, b"SQLite format 3\x00", Kind("SQLite database", "unknown", "sqlite")),
    (0, b"BM", Kind("BMP image", "image", "bmp")),
    (0, b"MZ", Kind("Windows executable", "executable", "exe")),
    (0, b"\xff\xfb", Kind("MP3 audio", "media", "mp3")),
]

_TEXT_CONTROLS = {9, 10, 11, 12, 13, 27}


def signature(data: bytes, strong_only: bool = False) -> Optional[Kind]:
    """Match a file signature, or return None."""
    if data[:4] == b"RIFF":
        riff = {b"WAVE": Kind("WAV audio", "media", "wav"),
                b"AVI ": Kind("AVI video", "media", "avi"),
                b"WEBP": Kind("WebP image", "image", "webp")}
        return riff.get(data[8:12])
    for offset, magic, kind in _SIGNATURES:
        if strong_only and len(magic) < 3:
            continue
        if data.startswith(magic, offset):
            if kind.ext == "zip" and b"[Content_Types].xml" in data[:4096]:
                return Kind("Office document", "office", "docx")
            return kind
    return None


def is_text(data: bytes) -> bool:
    """True when nearly everything is readable text (ASCII or UTF-8)."""
    if not data:
        return False
    sample = data[:65536]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as err:
        # Only forgive a character cut in half by the sampling above.
        if len(data) <= len(sample) or err.start < len(sample) - 4:
            return False
        text = sample[:err.start].decode("utf-8")
    good = sum(1 for ch in text if ch.isprintable() or ord(ch) in _TEXT_CONTROLS)
    return good >= 0.97 * len(text)


def identify(data: bytes) -> Kind:
    if not data:
        return Kind("empty file", "unknown", "bin")
    # Short signatures such as "BM" are also ordinary words, so text wins.
    kind = signature(data, strong_only=True)
    if kind:
        return kind
    if is_text(data):
        if data.startswith(b"#!"):
            return Kind("script", "text", "txt")
        return Kind("text", "text", "txt")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return Kind("UTF-16 text", "text", "txt")
    return signature(data) or Kind("unknown data", "unknown", "bin")
