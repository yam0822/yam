"""Unpack archives, crack weak passwords, and carve files out of other files.

Archive contents are only ever read into memory, or into a private temporary
folder for 7z, so a hostile file name cannot write anywhere else.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import os
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from typing import Dict, List, NamedTuple, Optional

from .engine import Engine, Item, check, last_resort
from .identify import identify
from .passwords import candidates, find_wordlist

_BAD_ARCHIVE = (zipfile.BadZipFile, tarfile.TarError, zlib.error, OSError, EOFError, ValueError,
                RuntimeError, NotImplementedError, struct.error, KeyError)


@check("archive", "office")
def unpack_archive(engine: Engine, item: Item) -> None:
    if item.kind.ext in ("zip", "docx"):
        _unzip(engine, item)
    elif item.kind.ext == "tar":
        _untar(engine, item)
    elif item.kind.ext in ("7z", "rar"):
        _un7z(engine, item, b"")


# ---- ZIP ----

def _unzip(engine: Engine, item: Item, password: Optional[bytes] = None) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(item.data))
    except _BAD_ARCHIVE:
        engine.report.note("A ZIP archive is damaged; trying 7z on it.")
        _un7z(engine, item, b"")
        return
    names = "\n".join(archive.namelist())
    extras = [archive.comment, names.encode("utf-8", "replace")]
    extras += [info.comment for info in archive.infolist()]
    for text in extras:
        engine.report.flags += engine.finder.scan(text, item.steps + ("archive listing",))
        engine.clues.append(text.decode("utf-8", "replace"))
    for info in archive.infolist():
        if engine.out_of_time():
            return
        if info.is_dir():
            continue
        steps = item.steps + (f"unzip {info.filename}",)
        locked = bool(info.flag_bits & 1)
        if locked and password is None:
            # Some challenges only set the "encrypted" marker. If the contents
            # pass their checksum without a password, that is what happened.
            info.flag_bits &= ~1
            steps = item.steps + (f"ignore fake encryption, unzip {info.filename}",)
        if info.file_size > engine.budget():
            engine.report.note("Stopped unpacking: the size limit was reached.")
            continue
        try:
            with archive.open(info, pwd=password) as handle:
                data = handle.read(engine.budget() + 1)
        except _BAD_ARCHIVE:
            if not locked:
                engine.report.note(f"Could not unpack {info.filename}: damaged or unsupported.")
            continue
        engine.add(data, steps, info.filename)


class _Lock(NamedTuple):
    """What is needed to test a password against one encrypted ZIP member."""
    info: zipfile.ZipInfo
    aes_bits: int      # 0 for the old ZipCrypto scheme
    header: bytes      # ZipCrypto header, or AES salt + verifier
    check: int         # expected last header byte (ZipCrypto)


def _zip_locks(data: bytes) -> List[_Lock]:
    locks = []
    for info in zipfile.ZipFile(io.BytesIO(data)).infolist():
        if not info.flag_bits & 1 or info.is_dir():
            continue
        start = info.header_offset
        name_size, extra_size = struct.unpack("<HH", data[start + 26:start + 30])
        body = start + 30 + name_size + extra_size
        if info.compress_type == 99:
            position = 0
            while position + 4 <= len(info.extra):
                tag, size = struct.unpack("<HH", info.extra[position:position + 4])
                if tag == 0x9901 and size >= 7:
                    bits = {1: 128, 2: 192, 3: 256}[info.extra[position + 8]]
                    locks.append(_Lock(info, bits, data[body:body + bits // 16 + 2], 0))
                position += 4 + size
        else:
            check_byte = info._raw_time >> 8 if info.flag_bits & 8 else info.CRC >> 24
            locks.append(_Lock(info, 0, data[body:body + 12], check_byte & 255))
    return sorted(locks, key=lambda lock: lock.info.compress_size)


_CRC = [0] * 256
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = _c >> 1 ^ (0xEDB88320 if _c & 1 else 0)
    _CRC[_n] = _c


def _zipcrypto_matches(password: bytes, locks: List[_Lock]) -> bool:
    crc = _CRC
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    for byte in password:
        k0 = crc[(k0 ^ byte) & 255] ^ k0 >> 8
        k1 = ((k1 + (k0 & 255)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = crc[(k2 ^ k1 >> 24) & 255] ^ k2 >> 8
    start = k0, k1, k2
    for lock in locks:
        k0, k1, k2 = start
        plain = 0
        for byte in lock.header:
            mask = k2 | 2
            plain = byte ^ (mask * (mask ^ 1) >> 8 & 255)
            k0 = crc[(k0 ^ plain) & 255] ^ k0 >> 8
            k1 = ((k1 + (k0 & 255)) * 134775813 + 1) & 0xFFFFFFFF
            k2 = crc[(k2 ^ k1 >> 24) & 255] ^ k2 >> 8
        if plain != lock.check:
            return False
    return True


def _zipcrypto_opens(password: bytes, data: bytes, lock: _Lock) -> bool:
    """The header check passes 1 wrong password in 256; the checksum settles it."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)).open(lock.info, pwd=password) as handle:
            while handle.read(1 << 20):
                pass
        return True
    except _BAD_ARCHIVE:
        return False


def _aes_opens(password: bytes, data: bytes, lock: _Lock) -> bool:
    size = lock.aes_bits // 8
    salt, verifier = lock.header[:-2], lock.header[-2:]
    keys = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * size + 2)
    if keys[-2:] != verifier:
        return False
    start = data.index(lock.header, lock.info.header_offset) + len(lock.header)
    end = start + lock.info.compress_size - len(lock.header) - 10
    seal = hmac.new(keys[size:2 * size], data[start:end], "sha1").digest()[:10]
    return seal == data[end:end + 10]


@last_resort("archive")
def crack_archive(engine: Engine, item: Item) -> None:
    if item.kind.ext == "zip":
        try:
            locks = _zip_locks(item.data)
        except _BAD_ARCHIVE:
            return
        if not locks:
            return
        aes = [lock for lock in locks if lock.aes_bits]
        if aes:
            def opens(password): return _aes_opens(password, item.data, aes[0])
        else:
            def opens(password):
                return (_zipcrypto_matches(password, locks[:3])
                        and _zipcrypto_opens(password, item.data, locks[0]))
        password = _crack(engine, item, opens)
        if password is None:
            return
        opened = item.after(f"password {password.decode('utf-8', 'replace')!r}")
        if aes:
            _un7z(engine, opened, password)
        else:
            _unzip(engine, opened, password)
    elif item.kind.ext in ("7z", "rar") and shutil.which("7z"):
        if _run_7z(item, b"", "t", engine.time_left()) == 0:
            return  # not locked
        password = _crack(engine, item, lambda word: (
            _run_7z(item, word, "t", engine.time_left()) == 0))
        if password is not None:
            _un7z(engine, item.after(
                f"password {password.decode('utf-8', 'replace')!r}"), password)


def _crack(engine: Engine, item: Item, opens) -> Optional[bytes]:
    tried = 0
    for password in candidates(engine.words(), engine.wordlist):
        if engine.out_of_time():
            break
        tried += 1
        if opens(password):
            engine.report.note(f"The {item.kind.name}'s password is "
                               f"{password.decode('utf-8', 'replace')!r}.")
            return password
    note = f"The {item.kind.name} is locked. Tried {tried:,} passwords without success."
    if not find_wordlist(engine.wordlist):
        note += " Give a bigger list with --wordlist."
    engine.report.note(note)
    return None


# ---- tar ----

def _untar(engine: Engine, item: Item) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(item.data), mode="r:") as archive:
            for member in archive:
                if engine.out_of_time():
                    return
                if not member.isfile():  # never follow links or devices
                    continue
                if member.size > engine.budget():
                    engine.report.note("Stopped unpacking: the size limit was reached.")
                    continue
                handle = archive.extractfile(member)
                if handle:
                    engine.add(handle.read(), item.steps + (f"untar {member.name}",), member.name)
    except _BAD_ARCHIVE:
        engine.report.note("A tar archive is damaged; some files may be missing.")


# ---- 7z and RAR ----

def _run_7z(item: Item, password: bytes, action: str, seconds: float, *extra: str) -> int:
    """Run 7z on an item. Returns its exit code, or -1 if it could not finish."""
    with tempfile.TemporaryDirectory(prefix="yam-") as folder:
        path = os.path.join(folder, "archive")
        with open(path, "wb") as handle:
            handle.write(item.data)
        try:
            return subprocess.run(["7z", action, "-y", "-p" + os.fsdecode(password), *extra,
                                   "--", path], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=max(0.1, seconds)).returncode
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return -1


def _unpacked_size(item: Item, password: bytes) -> Optional[int]:
    with tempfile.TemporaryDirectory(prefix="yam-") as folder:
        path = os.path.join(folder, "archive")
        with open(path, "wb") as handle:
            handle.write(item.data)
        try:
            done = subprocess.run(["7z", "l", "-slt", "-p" + os.fsdecode(password), "--", path],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=20)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None
    return sum(int(n) for n in re.findall(rb"(?m)^Size = (\d+)", done.stdout))


def _un7z(engine: Engine, item: Item, password: bytes) -> None:
    if not shutil.which("7z"):
        engine.report.note(f"7z is needed to unpack a {item.kind.name} (see: yam doctor).")
        return
    size = _unpacked_size(item, password)
    if size is None or size > engine.budget():
        engine.report.note("Stopped unpacking: the size limit was reached.")
        return
    with tempfile.TemporaryDirectory(prefix="yam-") as folder:
        if _run_7z(item, password, "x", engine.time_left(), "-o" + folder) == -1:
            engine.report.note("7z did not finish unpacking an archive.")
        for name, data in _read_tree(folder).items():
            engine.add(data, item.steps + (f"unpack {name}",), name)


def _read_tree(folder: str) -> Dict[str, bytes]:
    found = {}
    for parent, _folders, files in os.walk(folder):  # does not follow links
        for name in sorted(files):
            path = os.path.join(parent, name)
            if stat.S_ISREG(os.lstat(path).st_mode):
                with open(path, "rb") as handle:
                    found[os.path.relpath(path, folder)] = handle.read()
    return found


# ---- Carving ----

_EMBEDDED = re.compile(
    rb"\x89PNG\r\n\x1a\n|\xff\xd8\xff[\xe0\xe1\xdb\xee]|GIF8[79]a|%PDF-1|PK\x03\x04"
    rb"|\x1f\x8b\x08[\x00\x08]|BZh[1-9]1AY&SY|\xfd7zXZ\x00|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07"
    rb"|\x7fELF[\x01\x02][\x01\x02]\x01")
MAX_CARVED = 20


@check("image", "media", "pdf", "unknown")
def carve(engine: Engine, item: Item) -> None:
    """Pull out files hidden inside, or stuck on the end of, another file."""
    zip_found = False
    for count, match in enumerate(_EMBEDDED.finditer(item.data, 1)):
        if count >= MAX_CARVED:
            engine.report.note(f"Only the first {MAX_CARVED} embedded files were examined.")
            break
        if match.group().startswith(b"PK"):
            if zip_found:  # each file inside a ZIP has this signature too
                continue
            zip_found = True
        data = item.data[match.start():]
        engine.add(data, item.steps + (f"{identify(data).name} at byte {match.start()}",))
