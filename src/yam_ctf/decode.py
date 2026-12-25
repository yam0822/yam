"""Decoders, and a search that peels off stacked layers of encoding.

Every decoder takes bytes and returns bytes, or None when the input is not in
that encoding. A decode only counts if the result is readable text or a known
file type, which is what keeps the search from drowning in garbage.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import heapq
import html
import itertools
import lzma
import re
import time
import urllib.parse
import zlib
from typing import Callable, List, NamedTuple, Optional, Tuple

from .flags import Flag, FlagFinder, rot13
from .identify import is_text, signature

MAX_TEXT = 2_000_000          # largest input tried as encoded text
MAX_OUTPUT = 50_000_000       # largest output of one decompression
LZMA_MEMORY = 256 * 1024 * 1024
READABLE = 6.0                # english() score of real prose; random letters get about 4

Decoder = Callable[[bytes], Optional[bytes]]


# ---- Encodings ----

def _compact(data: bytes) -> bytes:
    return b"".join(data.split())


def from_hex(data: bytes) -> Optional[bytes]:
    digits = re.sub(rb"0x|\\x|[\s:,;\-]", b"", data, flags=re.I)
    if len(digits) < 4 or len(digits) % 2 or not re.fullmatch(rb"[0-9a-fA-F]+", digits):
        return None
    return binascii.unhexlify(digits)


def from_base64(data: bytes) -> Optional[bytes]:
    text = _compact(data).rstrip(b"=")
    if len(text) < 4 or len(text) % 4 == 1 or not re.fullmatch(rb"[A-Za-z0-9+/_\-]+", text):
        return None
    text = text.translate(bytes.maketrans(b"-_", b"+/"))
    return base64.b64decode(text + b"=" * (-len(text) % 4))


def from_base32(data: bytes) -> Optional[bytes]:
    text = _compact(data).rstrip(b"=").upper()
    if len(text) < 8 or len(text) % 8 in (1, 3, 6) or not re.fullmatch(rb"[A-Z2-7]+", text):
        return None
    return base64.b32decode(text + b"=" * (-len(text) % 8))


def from_base85(data: bytes) -> Optional[bytes]:
    text = data.strip()
    if len(text) < 10:
        return None
    try:
        return base64.b85decode(_compact(text))
    except ValueError:
        return None


def from_ascii85(data: bytes) -> Optional[bytes]:
    text = data.strip()
    if text.startswith(b"<~") and text.endswith(b"~>"):
        text = text[2:-2]
    if len(text) < 10:
        return None
    try:
        return base64.a85decode(text)
    except ValueError:
        return None


def from_binary(data: bytes) -> Optional[bytes]:
    groups = re.split(rb"[\s,]+", data.strip())
    if not all(re.fullmatch(rb"[01]+", g) for g in groups):
        return None
    if len(groups) == 1 or len({len(g) for g in groups}) > 1:
        bits = b"".join(groups)
        size = 8 if len(bits) % 8 == 0 else 7
        if len(bits) < 16 or len(bits) % size:
            return None
        groups = [bits[i:i + size] for i in range(0, len(bits), size)]
    if len(groups[0]) not in (7, 8):
        return None
    return bytes(int(g, 2) for g in groups)


def _from_numbers(data: bytes, base: int, pattern: bytes) -> Optional[bytes]:
    parts = [p for p in re.split(rb"[\s,;]+", data.strip(b" \t\r\n[]()")) if p]
    if len(parts) < 3 or not all(re.fullmatch(pattern, p) for p in parts):
        return None
    values = [int(p, base) for p in parts]
    return bytes(values) if max(values) < 256 else None


def from_decimal(data: bytes) -> Optional[bytes]:
    return _from_numbers(data, 10, rb"[0-9]{1,3}")


def from_octal(data: bytes) -> Optional[bytes]:
    return _from_numbers(data, 8, rb"[0-7]{2,3}")


_MORSE = dict(zip(
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- "
    "...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. "
    ".-.-.- --..-- ..--.. -.-.-- -..-. .--.-. -....- ..--.- ---... -.--. -.--.-".split(),
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?!/@-_:()"))


def from_morse(data: bytes) -> Optional[bytes]:
    text = data.decode("utf-8", "replace").strip()
    text = text.translate(str.maketrans("·•−–, ", "..---"))
    if len(text) < 5 or not re.fullmatch(r"[.\-/|\s]+", text):
        return None
    words = []
    for word in re.split(r"\s*[/|\n]\s*|\s{3,}", text):
        symbols = word.split()
        if not all(s in _MORSE for s in symbols):
            return None
        if symbols:
            words.append("".join(_MORSE[s] for s in symbols))
    out = " ".join(words)
    return out.encode() if len(out) > 1 else None


def from_url(data: bytes) -> Optional[bytes]:
    if not re.search(rb"%[0-9a-fA-F]{2}", data):
        return None
    return urllib.parse.unquote_to_bytes(data)


def from_html(data: bytes) -> Optional[bytes]:
    if not re.search(rb"&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);", data):
        return None
    return html.unescape(data.decode("utf-8", "replace")).encode()


# ---- Compression ----

class Inflated(NamedTuple):
    data: bytes
    complete: bool  # False: damaged, or stopped at the size limit


def decompress(data: bytes, limit: int = MAX_OUTPUT) -> Optional[Inflated]:
    """Unpack gzip, bzip2 or xz without ever producing more than `limit` bytes."""
    if data.startswith(b"\x1f\x8b\x08"):
        def new(): return zlib.decompressobj(31)
    elif data.startswith(b"BZh"):
        def new(): return bz2.BZ2Decompressor()
    elif data.startswith(b"\xfd7zXZ\x00"):
        def new(): return lzma.LZMADecompressor(memlimit=LZMA_MEMORY)
    else:
        return None
    magic, out, complete = data[:3], bytearray(), True
    while data.startswith(magic):  # these formats allow several streams in a row
        if len(out) >= limit:
            complete = False
            break
        stream = new()
        try:
            out += stream.decompress(data, limit - len(out))
        except (zlib.error, OSError, EOFError, ValueError, lzma.LZMAError):
            complete = False
            break
        if not stream.eof:
            complete = False
            break
        data = stream.unused_data
    return Inflated(bytes(out), complete) if out else None


def _decompressed(data: bytes) -> Optional[bytes]:
    result = decompress(data)
    return result.data if result else None


# ---- Search ----

ENCODINGS: List[Tuple[str, Decoder]] = [
    ("binary", from_binary),
    ("hex", from_hex),
    ("decimal", from_decimal),
    ("octal", from_octal),
    ("Morse code", from_morse),
    ("URL encoding", from_url),
    ("HTML entities", from_html),
    ("Base32", from_base32),
    ("Base64", from_base64),
    ("Base85", from_base85),
    ("Ascii85", from_ascii85),
]

# These "work" on any text, so they prove nothing and are used sparingly.
TRANSFORMS: List[Tuple[str, Decoder]] = [
    ("ROT13", rot13),
    ("reverse", lambda data: data.strip()[::-1]),
]


class Decoded(NamedTuple):
    data: bytes
    steps: Tuple[str, ...]


class Solution(NamedTuple):
    """What breaking a cipher produced."""
    flags: List[Flag]
    decoded: List[Decoded]


class SearchResult(NamedTuple):
    flags: List[Flag]
    decoded: List[Decoded]  # best guesses first
    finished: bool          # False: stopped by a limit


def believable(data: bytes) -> bool:
    return len(data) > 1 and (is_text(data) or signature(data, strong_only=True) is not None)


def search(data: bytes, finder: FlagFinder, *, max_layers: int = 50, max_transforms: int = 2,
           max_nodes: int = 500, deadline: Optional[float] = None) -> SearchResult:
    """Undo layers of encoding, trying the paths with the least guesswork first."""
    order = itertools.count()
    queue = [(0, 0, next(order), data, ())]
    seen = {data}
    shaped: List[Flag] = []
    ends: List[Decoded] = []
    finished = True
    nodes = 0

    while queue:
        if nodes >= max_nodes or (deadline and time.monotonic() > deadline):
            finished = False
            break
        transforms, layers, _, blob, steps = heapq.heappop(queue)
        nodes += 1

        hits = finder.find(blob, steps, shaped=transforms == 0)
        likely = [f for f in hits if f.likely]
        if likely:
            return SearchResult(likely, [Decoded(blob, steps)], True)
        shaped += hits

        def push(out: bytes, label: str, extra: int) -> None:
            seen.add(out)
            heapq.heappush(queue, (transforms + extra, layers + 1, next(order), out,
                                   steps + (label,)))

        if layers >= max_layers:
            finished = False
            continue
        inflated = _decompressed(blob)
        if inflated is not None:
            if inflated not in seen:
                push(inflated, "decompress", 0)
            continue
        text = is_text(blob) and len(blob) <= MAX_TEXT
        progressed = False
        if text:
            for label, decoder in ENCODINGS:
                out = decoder(blob)
                if out and out != blob and out not in seen and believable(out):
                    push(out, label, 0)
                    progressed = True
        if steps and not progressed:
            ends.append(Decoded(blob, steps))
        if text and transforms < max_transforms:
            for label, transform in TRANSFORMS:
                out = transform(blob)
                if out and out not in seen:
                    push(out, label, 1)

    return SearchResult(shaped, _best(data, ends), finished)


def _best(original: bytes, ends: List[Decoded]) -> List[Decoded]:
    """Keep results backed by a real decode, plus a guess only if it clearly reads better."""
    def score(found: Decoded) -> Tuple[bool, float]:
        return is_text(found.data), english(found.data)

    names = {label for label, _ in TRANSFORMS}
    real = [d for d in ends if d.steps[-1] not in names]
    guesses = [d for d in ends if d.steps[-1] in names]
    if guesses:
        guess = max(guesses, key=score)
        baseline = max([english(original)] + [english(d.data) for d in real])
        if english(guess.data) > max(READABLE, 1.25 * baseline):
            real.append(guess)
    return sorted(real, key=score, reverse=True)


LETTERS = dict(zip("etaoinshrdlcumwfgypbvkjxqz ", (
    12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0, 4.3, 4.0, 2.8, 2.8, 2.4, 2.4, 2.2, 2.0,
    2.0, 1.9, 1.5, 1.0, 0.8, 0.2, 0.2, 0.1, 0.1, 13.0)))
_WORDS = set("the be to of and a in that have it for not on with as you do at this but by from "
             "they we say or will my one all would there what so up out if about who get which "
             "go me when make can like time no just him know take is are was has your here "
             "flag password secret key hello world welcome".split())


def english(data: bytes) -> float:
    """Rough score of how much something reads like English."""
    text = data[:5000].decode("utf-8", "replace").lower()
    if not text:
        return 0.0
    return sum(LETTERS.get(ch, 0) for ch in text) / len(text) + 5 * common_words(data)


def common_words(data: bytes) -> float:
    """The share of words that are among the most common in English (and in CTFs)."""
    words = re.findall(r"[a-z]+", data[:5000].decode("utf-8", "replace").lower())
    return sum(w in _WORDS for w in words) / len(words) if words else 0.0