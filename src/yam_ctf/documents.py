"""Look inside PDF and Office documents, including macros."""

from __future__ import annotations

import base64
import binascii
import html
import io
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from typing import Dict, Iterator, List

from .engine import Engine, Item, check

MAX_STREAMS = 400
MAX_INFLATED = 20_000_000


# ---- PDF ----

def pdf_streams(data: bytes) -> Iterator[bytes]:
    """Yield the decoded contents of each PDF stream."""
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", data, re.S):
        before = data[max(0, match.start() - 2000):match.start()]
        header = before[before.rfind(b" obj") + 1:]
        body = match.group(1)
        for name in re.findall(rb"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85)\b", header):
            try:
                if name.startswith(b"Fl"):
                    body = zlib.decompressobj().decompress(body, MAX_INFLATED)
                elif name in (b"ASCIIHexDecode", b"AHx"):
                    digits = re.sub(rb"[^0-9A-Fa-f]", b"", body.split(b">")[0])
                    body = binascii.unhexlify(digits + b"0" * (len(digits) % 2))
                else:
                    body = base64.a85decode(body.strip().split(b"~>")[0].replace(b"<~", b""))
            except (zlib.error, ValueError):
                break
        yield body


_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b""}


def _pdf_string(raw: bytes) -> bytes:
    def unescape(match):
        code = match.group(1)
        return bytes([int(code, 8) & 255]) if code[:1].isdigit() else _ESCAPES.get(code, code)
    return re.sub(rb"\\([0-7]{1,3}|.)", unescape, raw, flags=re.S)


_STRING = rb"\((?:[^()\\]|\\.)*\)|<[0-9A-Fa-f\s]+>"


_SHOWN = re.compile(rb"(?s)\[((?:" + _STRING + rb"|[^\]()<>])*)\]\s*TJ|(" + _STRING
                    + rb")\s*(?:Tj|'|\")")


def pdf_text(content: bytes) -> bytes:
    """Collect the text a page draws, whatever its colour, size or position."""
    out = []
    for shown in _SHOWN.finditer(content):
        for part in re.findall(rb"(?s)" + _STRING, shown.group(1) or shown.group(2)):
            if part.startswith(b"("):
                out.append(_pdf_string(part[1:-1]))
            else:
                digits = re.sub(rb"\s", b"", part[1:-1])
                out.append(binascii.unhexlify(digits + b"0" * (len(digits) % 2)))
    return b"".join(out)


@check("pdf")
def read_pdf(engine: Engine, item: Item) -> None:
    if re.search(rb"/Encrypt\s+\d+ \d+ R|/Encrypt\s*<<", item.data):
        engine.report.note("The PDF is encrypted, so its contents could not be read. Crack it with "
                           "pdf2john and john, then: qpdf --decrypt --password=... in.pdf out.pdf")
        return
    pages = []
    for number, body in enumerate(pdf_streams(item.data), 1):
        if number > MAX_STREAMS or engine.out_of_time():
            engine.report.note(f"Only the first {number - 1} PDF streams were examined.")
            break
        text = pdf_text(body)
        if text:
            pages.append(text)
            body = _SHOWN.sub(b"", body)  # what is left may still hide a comment
        engine.add(body, item.steps + (f"PDF stream {number}",))
    engine.add(b"\n".join(pages), item.steps + ("PDF text",))
    strings = [_pdf_string(s[1:-1]) for s in re.findall(rb"(?s)\((?:[^()\\]|\\.)*\)", item.data[:5_000_000])]
    engine.add(b"\n".join(s for s in strings if len(s) >= 6), item.steps + ("PDF strings",))
    if shutil.which("pdftotext"):  # understands fonts that the code above does not
        try:
            done = subprocess.run(["pdftotext", "-", "-"], input=item.data, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=min(10, engine.time_left() + 1))
            engine.add(done.stdout.strip(), item.steps + ("pdftotext",))
        except (OSError, subprocess.TimeoutExpired):
            pass


# ---- Office ----

@check("office")
def read_office(engine: Engine, item: Item) -> None:
    if item.kind.ext == "docx":
        try:
            archive = zipfile.ZipFile(io.BytesIO(item.data))
            for info in archive.infolist():
                # Word splits sentences into pieces, so join them before looking.
                if info.filename.endswith(".xml") and info.file_size <= engine.budget():
                    text = re.sub(rb"</(?:w:p|a:p|si|row)>", b"\n", archive.read(info))
                    text = html.unescape(re.sub(rb"<[^>]*>", b"", text).decode("utf-8", "replace"))
                    engine.add(text.strip().encode(), item.steps + (f"text of {info.filename}",))
        except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError, NotImplementedError,
                EOFError):
            engine.report.note("The Office document is damaged.")
        return
    try:
        streams = ole_streams(item.data)
    except (struct.error, IndexError, ValueError):
        engine.report.note("The Office document is damaged.")
        return
    for name, data in streams.items():
        source = vba_source(data)
        if source:
            steps = item.steps + (f"macro {name}",)
            engine.report.note(f"The document contains a macro: {name}")
            engine.add(source, steps, name + ".vba")
            for text in vba_strings(source):
                engine.add(text, steps + ("joined strings",))
        else:
            engine.add(data, item.steps + (f"stream {name}",), name)


def ole_streams(data: bytes) -> Dict[str, bytes]:
    """Read every stream of an OLE compound file, the container of old Office formats."""
    sector = 1 << struct.unpack("<H", data[30:32])[0]
    small = 1 << struct.unpack("<H", data[32:34])[0]
    if sector not in (512, 4096) or small != 64:
        raise ValueError("bad sector size")
    first_dir, _, cutoff, first_small, _, next_difat, _ = struct.unpack("<7I", data[48:76])

    def read(number: int) -> bytes:
        return data[(number + 1) * sector:(number + 2) * sector]

    def numbers(raw: bytes) -> List[int]:
        return list(struct.unpack(f"<{len(raw) // 4}I", raw[:len(raw) // 4 * 4]))

    def chain(start: int, links: List[int]) -> Iterator[int]:
        seen = set()
        while start < len(links) and start not in seen:  # a loop would never end
            seen.add(start)
            yield start
            start = links[start]

    tables, visited = numbers(data[76:512]), set()
    while next_difat < 0xFFFFFFFA and next_difat not in visited:
        visited.add(next_difat)
        entries = numbers(read(next_difat))
        if not entries:
            break
        tables += entries[:-1]
        next_difat = entries[-1]
    fat = [n for table in tables if table < 0xFFFFFFFA for n in numbers(read(table))]

    def big(start: int) -> bytes:
        return b"".join(read(n) for n in chain(start, fat))

    small_fat = numbers(big(first_small))
    directory = big(first_dir)
    entries = [directory[i:i + 128] for i in range(0, len(directory) - 127, 128)]
    pool = big(struct.unpack("<I", entries[0][116:120])[0])
    found = {}
    for entry in entries:
        if entry[66] != 2:
            continue
        size_of_name = max(0, struct.unpack("<H", entry[64:66])[0] - 2)
        name = entry[:size_of_name].decode("utf-16-le", "replace")
        start, size = struct.unpack("<II", entry[116:124])
        if size < cutoff:
            body = b"".join(pool[n * 64:n * 64 + 64] for n in chain(start, small_fat))
        else:
            body = big(start)
        while name in found:
            name += "_"
        found[name] = body[:size]
    return found


def vba_source(stream: bytes) -> bytes:
    """Decompress the source code that VBA modules store after their compiled form."""
    start = re.search(rb"\x01..\x00Attribut", stream, re.S)
    if not start:
        return b""
    out, position = bytearray(), start.start() + 1
    while position + 2 <= len(stream):
        header = struct.unpack("<H", stream[position:position + 2])[0]
        end = min(len(stream), position + (header & 0xFFF) + 3)
        position += 2
        begin = len(out)
        if not header & 0x8000:
            out += stream[position:position + 4096]
            position += 4096
            continue
        while position < end:
            flags = stream[position]
            position += 1
            for bit in range(8):
                if position >= end:
                    break
                if not flags >> bit & 1:
                    out.append(stream[position])
                    position += 1
                    continue
                if position + 2 > end:
                    return bytes(out)
                token = struct.unpack("<H", stream[position:position + 2])[0]
                position += 2
                bits = max(4, (len(out) - begin - 1).bit_length())
                length = (token & 0xFFFF >> bits) + 3
                offset = (token >> 16 - bits) + 1
                if offset > len(out):
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-offset])
        if len(out) > MAX_INFLATED:
            break
    return bytes(out)


def vba_strings(source: bytes) -> Iterator[bytes]:
    """Join pieces such as "pi" & "co" & Chr(67), a common way to hide text in macros."""
    piece = rb"(?:\"(?:[^\"\r\n]|\"\")*\"|Chr[BW]?\$?\(\s*\d+\s*\))"
    source = re.sub(rb"[ \t]_\r?\n", b" ", source)
    for match in re.finditer(rb"(?i)" + piece + rb"(?:\s*[&+]\s*" + piece + rb")+", source):
        parts = re.findall(rb"(?i)\"((?:[^\"\r\n]|\"\")*)\"|Chr[BW]?\$?\(\s*(\d+)\s*\)", match.group())
        yield b"".join(bytes([int(code) & 255]) if code else text.replace(b'""', b'"')
                       for text, code in parts)
