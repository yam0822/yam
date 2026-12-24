"""Shared by the test files: solving, and building challenge files."""

import binascii
import contextlib
import io
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from yam_ctf import cli  # noqa: E402
from yam_ctf.engine import Engine, Limits  # noqa: E402
from yam_ctf.flags import FlagFinder  # noqa: E402

FLAG = b"picoCTF{pr4ctice_m4kes_perfect}"


def solve(data, spec=None, wordlist=None, keep_going=False, **limits):
    return Engine(FlagFinder(spec), Limits(**limits), wordlist, keep_going).solve(data)


def likely(data, spec=None, **options):
    return [f.text for f in solve(data, spec, **options).likely()]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(pixels, width, height, color=2, filters=(0,)):
    """Build a PNG from raw 8-bit samples, cycling through the given row filters."""
    step = {0: 1, 2: 3, 4: 2, 6: 4}[color]
    row = width * step
    above, rows = bytes(row), b""
    for y in range(height):
        line = pixels[y * row:(y + 1) * row]
        kind = filters[y % len(filters)]
        out = bytearray()
        for i, value in enumerate(line):
            left, corner = (line[i - step], above[i - step]) if i >= step else (0, 0)
            up = above[i]
            guess = min((left, up, corner), key=lambda v: abs(left + up - corner - v))
            out.append(value - (0, left, up, (left + up) // 2, guess)[kind] & 255)
        rows += bytes([kind]) + out
        above = line
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, color, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def resize_png(data, width, height, fix_checksum):
    """Lie about the size, as "tunn3l v1s10n" style challenges do."""
    ihdr = b"IHDR" + struct.pack(">II", width, height) + data[24:29]
    checksum = struct.pack(">I", zlib.crc32(ihdr)) if fix_checksum else data[29:33]
    return data[:12] + ihdr + checksum + data[33:]


def hide_bits(samples, message, bit=0):
    out = bytearray(samples)
    for i, value in enumerate("".join(format(c, "08b") for c in message)):
        out[i] = out[i] & ~(1 << bit) | int(value) << bit
    return bytes(out)


def zip_one(name, data, password=None, fake_lock=False):
    """A one-file ZIP, optionally locked with ZipCrypto."""
    crc, body, flags = zlib.crc32(data), data, 1 if password or fake_lock else 0
    if password:
        keys = [0x12345678, 0x23456789, 0x34567890]

        def update(byte):
            keys[0] = binascii.crc32(bytes([byte]), keys[0] ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
            keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
            keys[2] = binascii.crc32(bytes([keys[1] >> 24]), keys[2] ^ 0xFFFFFFFF) ^ 0xFFFFFFFF

        for byte in password:
            update(byte)
        body = bytearray()
        for byte in bytes(11) + bytes([crc >> 24]) + data:
            mask = keys[2] & 0xFFFF | 2
            body.append(byte ^ (mask * (mask ^ 1) >> 8 & 255))
            update(byte)
    name = name.encode()
    common = struct.pack("<HHHHHIIIHH", 20, flags, 0, 0, 33, crc, len(body), len(data),
                         len(name), 0)
    local = b"PK\x03\x04" + common + name + bytes(body)
    central = b"PK\x01\x02\x14\x00" + common + struct.pack("<HHHII", 0, 0, 0, 0, 0) + name
    return local + central + struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(central),
                                         len(local), 0)
