"""Repair broken images and look for data hidden in their pixels."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import zlib
from typing import Dict, Iterator, NamedTuple, Optional, Tuple

from .engine import Engine, Item, check, last_resort
from .identify import signature
from .passwords import candidates

PNG = b"\x89PNG\r\n\x1a\n"
MAX_PIXEL_BYTES = 1_500_000    # decoded per image; hidden data starts at the top
MAX_INFLATED = 100_000_000
STEGHIDE_SECONDS = 12


# ---- PNG structure ----

class Header(NamedTuple):
    width: int
    height: int
    depth: int
    color: int
    interlaced: int

    @property
    def channels(self) -> int:
        return {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(self.color, 0)

    def row_bytes(self, width: Optional[int] = None) -> int:
        """Size of one row, including its leading filter byte."""
        return ((width or self.width) * self.channels * self.depth + 7) // 8 + 1


def _chunks(data: bytes) -> Iterator[Tuple[bytes, int, int]]:
    """Yield (type, body start, body end) for each PNG chunk."""
    position = 8
    while position + 12 <= len(data):
        size = int.from_bytes(data[position:position + 4], "big")
        kind = data[position + 4:position + 8]
        if position + 12 + size > len(data) or not kind.isalpha():
            return
        yield kind, position + 8, position + 8 + size
        position += 12 + size
        if kind == b"IEND":
            return


def _header(data: bytes) -> Optional[Header]:
    if data[12:16] != b"IHDR" or len(data) < 33:
        return None
    width, height, depth, color, _, _, interlaced = struct.unpack(">IIBBBBB", data[16:29])
    header = Header(width, height, depth, color, interlaced)
    return header if header.channels and depth in (1, 2, 4, 8, 16) else None


def _pixels(data: bytes, limit: int) -> bytes:
    body = b"".join(data[a:b] for kind, a, b in _chunks(data) if kind == b"IDAT")
    try:
        return zlib.decompressobj().decompress(body, limit)
    except zlib.error:
        return b""


# ---- Repairs and leftovers ----

@check("unknown")
def repair_signature(engine: Engine, item: Item) -> None:
    """Restore an image whose first bytes were wiped or altered."""
    data = item.data
    header = data.find(b"IHDR", 0, 64)
    if header >= 4 and b"IDAT" in data:
        engine.add(PNG + b"\x00\x00\x00\x0d" + data[header:], item.steps + ("repair PNG header",))
    elif b"IDAT" in data and b"IEND" in data and len(data) > 33:
        engine.add(PNG + b"\x00\x00\x00\x0dIHDR" + data[16:], item.steps + ("repair PNG header",))
    elif data[6:11] == b"JFIF\x00":
        engine.add(b"\xff\xd8\xff\xe0" + data[4:], item.steps + ("repair JPEG header",))


@check("image")
def repair_png_size(engine: Engine, item: Item) -> None:
    """Reveal rows hidden by editing the size in the header."""
    header = _header(item.data) if item.data.startswith(PNG) else None
    if not header or header.interlaced:
        return
    available = len(_pixels(item.data, MAX_INFLATED))
    checksum = int.from_bytes(item.data[29:33], "big")
    intact = zlib.crc32(item.data[12:29]) == checksum
    if not available or (intact and available <= header.row_bytes() * header.height):
        return
    size = None
    if not intact:
        # The old checksum still describes the original size.
        for width in range(1, 20_001):
            height, rest = divmod(available, header.row_bytes(width))
            if not rest and height and zlib.crc32(
                    b"IHDR" + struct.pack(">II", width, height) + item.data[24:29]) == checksum:
                size = width, height
                break
    if size is None and header.width and available % header.row_bytes() == 0:
        size = header.width, available // header.row_bytes()
    if size is None or size == (header.width, header.height):
        return
    ihdr = b"IHDR" + struct.pack(">II", *size) + item.data[24:29]
    fixed = item.data[:12] + ihdr + struct.pack(">I", zlib.crc32(ihdr)) + item.data[33:]
    engine.add(fixed, item.steps + (f"repair PNG size to {size[0]}x{size[1]}",))
    engine.report.note(f"The image says it is {header.width}x{header.height} but is really "
                       f"{size[0]}x{size[1]}. Save the repaired one with -o and look at it.")


@check("image")
def trailing_data(engine: Engine, item: Item) -> None:
    end = _image_end(item.data)
    extra = item.data[end:] if end else b""
    if extra.strip(b"\x00\r\n"):
        engine.add(extra, item.steps + ("data after the image",))


def _image_end(data: bytes) -> int:
    if data.startswith(PNG):
        return next((end + 4 for kind, _, end in _chunks(data) if kind == b"IEND"), 0)
    if data.startswith(b"\xff\xd8"):
        # Step over the headers first: they may hold a thumbnail with its own end marker.
        position = 2
        while position + 4 <= len(data) and data[position] == 0xFF:
            size = int.from_bytes(data[position + 2:position + 4], "big")
            scan = data[position + 1] == 0xDA
            position += 2 + size
            if scan:
                return data.find(b"\xff\xd9", position) + 2 if b"\xff\xd9" in data[position:] else 0
    return 0


# ---- Least significant bits ----

def _png_samples(data: bytes) -> Optional[Dict[str, bytes]]:
    header = _header(data)
    if not header or header.interlaced or header.depth not in (8, 16):
        return None
    row = header.row_bytes()
    raw = _pixels(data, min(MAX_PIXEL_BYTES, row * header.height))
    if len(raw) < row:  # also stops an absurd width from reserving that much memory
        return None
    step = header.channels * header.depth // 8
    out = bytearray()
    above = bytearray(row - 1)
    for start in range(0, len(raw) - row + 1, row):
        above = _unfilter(raw[start], bytearray(raw[start + 1:start + row]), above, step)
        out += above
    if header.depth == 16:
        out = out[1::2]  # the low byte of each sample
    names = {1: "g", 2: "ga", 3: "rgb", 4: "rgba"}[header.channels]
    return {name: bytes(out[i::header.channels]) for i, name in enumerate(names)}


def _unfilter(kind: int, line: bytearray, above: bytearray, step: int) -> bytearray:
    if kind == 1:
        for i in range(step, len(line)):
            line[i] = line[i] + line[i - step] & 255
    elif kind == 2:
        for i, up in enumerate(above):
            line[i] = line[i] + up & 255
    elif kind == 3:
        for i, up in enumerate(above):
            left = line[i - step] if i >= step else 0
            line[i] = line[i] + (left + up >> 1) & 255
    elif kind == 4:
        for i, up in enumerate(above):
            left, corner = (line[i - step], above[i - step]) if i >= step else (0, 0)
            guess = left + up - corner
            a, b, c = abs(guess - left), abs(guess - up), abs(guess - corner)
            line[i] = line[i] + (left if a <= b and a <= c else up if b <= c else corner) & 255
    return line


def _bmp_samples(data: bytes) -> Optional[Dict[str, bytes]]:
    if not data.startswith(b"BM") or len(data) < 54:
        return None
    offset, _, width, height, _, depth, packed = struct.unpack("<IIiiHHI", data[10:34])
    if depth not in (24, 32) or packed not in (0, 3) or width <= 0 or not height:
        return None
    step = depth // 8
    row = (width * step + 3) // 4 * 4
    rows = range(min(abs(height), MAX_PIXEL_BYTES // row + 1))
    if height > 0:  # stored bottom row first
        rows = [height - 1 - n for n in rows]
    out = b"".join(data[offset + n * row:offset + n * row + width * step] for n in rows)
    return {name: out[i::step] for i, name in enumerate("bgra"[:step])}


_REVERSED_BITS = bytes(int(f"{n:08b}"[::-1], 2) for n in range(256))
_SECOND_BIT = bytes(n >> 1 for n in range(256))
_BIT = [bytes(48 + (n >> bit & 1) for n in range(256)) for bit in range(2)]


def _interleave(parts) -> bytes:
    size = min(len(part) for part in parts)
    out = bytearray(size * len(parts))
    for i, part in enumerate(parts):
        out[i::len(parts)] = part[:size]
    return bytes(out)


def pack_bits(values: bytes, count: int) -> Iterator[Tuple[str, bytes]]:
    """Join the lowest one or two bits of each byte, reading each result both ways round."""
    bits = values.translate(_BIT[0])
    if count == 2:
        bits = _interleave([values.translate(_BIT[1]), bits])
    bits = bits[:len(bits) // 8 * 8]
    if bits:
        stream = int(bits, 2).to_bytes(len(bits) // 8, "big")
        yield "", stream
        yield ", reversed bytes", stream.translate(_REVERSED_BITS)


def bit_streams(samples: Dict[str, bytes]) -> Iterator[Tuple[str, bytes]]:
    """Yield the low bits of the pixels, in the orders hiding tools commonly use."""
    names = "".join(samples)
    orders = ["rgb", "bgr", "rgba", "abgr"] + sorted(names)
    for order in orders:
        if not set(order) <= set(names):
            continue
        values = _interleave([samples[c] for c in order]) if len(order) > 1 else samples[order]
        for label, source, count in (("bit 1", values, 1), ("bits 1-2", values, 2),
                                     ("bit 2", values.translate(_SECOND_BIT), 1)):
            for direction, stream in pack_bits(source, count):
                yield f"pixel {label}, {order}{direction}", stream


@check("image")
def hidden_bits(engine: Engine, item: Item) -> None:
    samples = (_png_samples(item.data) if item.data.startswith(PNG) else _bmp_samples(item.data))
    if not samples:
        return
    for label, stream in bit_streams(samples):
        if engine.out_of_time():
            return
        steps = item.steps + (label,)
        engine.report.flags += engine.finder.find_known(stream, steps)
        if signature(stream, strong_only=True):
            engine.add(stream, steps)
        # Some tools store the length in the first four bytes.
        for start in (0, 4):
            text = re.match(rb"[\x20-\x7e\r\n\t]{10,}", stream[start:])
            if text and len(set(text.group())) >= 5:
                engine.add(text.group(), steps)
                break


# ---- steghide ----

@last_resort("image", "media")
def try_steghide(engine: Engine, item: Item) -> None:
    if item.kind.ext not in ("jpg", "bmp", "wav"):
        return
    if not shutil.which("steghide"):
        engine.report.note("steghide is not installed, so it was not tried (see: yam doctor).")
        return
    stop = min(engine.deadline, time.monotonic() + STEGHIDE_SECONDS)
    with tempfile.TemporaryDirectory(prefix="yam-") as folder:
        source = os.path.join(folder, "in." + item.kind.ext)
        target = os.path.join(folder, "out")
        with open(source, "wb") as handle:
            handle.write(item.data)
        tried = 0
        for password in candidates(engine.words(), engine.wordlist):
            left = stop - time.monotonic()
            if left <= 0:
                break
            tried += 1
            try:
                subprocess.run(["steghide", "extract", "-f", "-q", "-sf", source, "-xf", target,
                                "-p", os.fsdecode(password)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=left)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                continue
            if os.path.isfile(target):
                with open(target, "rb") as handle:
                    data = handle.read()
                shown = password.decode("utf-8", "replace")
                engine.add(data, item.steps + (f"steghide, password {shown!r}",))
                return
    engine.report.note(f"steghide found nothing with {tried:,} passwords. For a full wordlist, "
                       "try stegseek.")
