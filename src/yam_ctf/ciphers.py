"""Break classical ciphers and XOR."""

from __future__ import annotations

import re
import time
from collections import Counter
from typing import Iterable, Iterator, List, NamedTuple, Optional, Tuple

from . import decode
from .decode import READABLE, Decoded, english
from .engine import Engine, Item, last_resort
from .flags import Flag, FlagFinder
from .identify import is_text, signature
from .passwords import COMMON

MAX_TEXT = 20_000
MAX_XOR = 200_000
MAX_KEY = 20

LOWER = b"abcdefghijklmnopqrstuvwxyz"
UPPER = LOWER.upper()


class Solution(NamedTuple):
    flags: List[Flag]
    decoded: List[Decoded]


# ---- Ciphers ----

def affine(data: bytes, a: int, b: int) -> bytes:
    """Map each letter x to a*x + b. Caesar is a=1; Atbash is a=25, b=25."""
    order = [(a * i + b) % 26 for i in range(26)]
    return data.translate(bytes.maketrans(
        LOWER + UPPER, bytes(LOWER[i] for i in order) + bytes(UPPER[i] for i in order)))


def vigenere(data: bytes, key: bytes, start: int = 0) -> bytes:
    """Decrypt. The key moves on only at letters; `start` is how many it has used."""
    shifts = [k - 97 for k in key.lower()]
    out = bytearray(data)
    for i, ch in enumerate(data):
        base = 97 if 97 <= ch <= 122 else 65 if 65 <= ch <= 90 else 0
        if base:
            out[i] = (ch - base - shifts[start % len(shifts)]) % 26 + base
            start += 1
    return bytes(out)


def xor(data: bytes, key: bytes) -> bytes:
    pad = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(data), "big")


def _period(key: bytes) -> bytes:
    """Shorten a repeated key: LEMONLEMON -> LEMON."""
    for size in range(1, len(key)):
        if len(key) % size == 0 and key[:size] * (len(key) // size) == key:
            return key[:size]
    return key


# ---- Letters ----

def solve_letters(data: bytes, finder: FlagFinder, words: Iterable[str] = ()) -> Solution:
    """Try Caesar, Atbash, affine and Vigenere."""
    original = english(data)
    simple = [(f"Caesar, shift {shift}", affine(data, 1, -shift)) for shift in range(1, 26)]
    simple.append(("Atbash", affine(data, 25, 25)))
    others = [(f"affine, a={a} b={b}", affine(data, a, b))
              for a in range(3, 26, 2) if a != 13 for b in range(26) if (a, b) != (25, 25)]
    for label, out in simple:
        flags = finder.find_known(out, (label,))
        if flags:
            return Solution(flags, [Decoded(out, (label,))])
    for label, out in others:
        # Short prefixes such as HTB match by luck across this many attempts.
        flags = [f for f in finder.find_known(out, (label,)) if f.text.index("{") >= 4
                 ] if finder.prefixes else []
        if flags:
            return Solution(flags, [Decoded(out, (label,))])

    keyed = _vigenere_from_flag(data, finder, words)
    if keyed.flags:
        return keyed

    # Out of 300 affine keys, one makes any short text look like English.
    short = len(data) < 40
    results = [Decoded(out, (label,)) for label, out in (simple if short else simple + others)]
    statistical = _vigenere_from_statistics(data)
    if statistical:
        results.append(statistical)
    best = max(results, key=lambda d: english(d.data))
    if (len(data) >= 8 and english(best.data) > max(READABLE, 1.25 * original)
            and (not short or decode.common_words(best.data))):
        return Solution(finder.find(best.data, best.steps), [best])
    return Solution([], [])


def _vigenere_label(key: bytes) -> str:
    return f"Vigenere, key {key.decode().upper()}"


def _vigenere_from_flag(data: bytes, finder: FlagFinder, words: Iterable[str]) -> Solution:
    """Use the known start of a flag, either to test likely keys or to work out the key."""
    keys = {w.lower().encode() for w in [*words, *COMMON]
            if w.isascii() and w.isalpha() and 2 <= len(w) <= MAX_KEY}
    prefixes = {p.lower() for p in finder.prefixes if p.isalpha()}
    for match in re.finditer(rb"([A-Za-z]{3,20})\{[^{}\s]{1,200}\}", data):
        head = match.group(1).lower()
        before = len(re.findall(rb"[A-Za-z]", data[:match.start()]))
        for prefix in prefixes:
            if len(head) != len(prefix) or head == prefix:
                continue
            stream = bytes((c - p) % 26 + 97 for c, p in zip(head, prefix))
            for start in {0, before}:
                found = None
                for key in keys:
                    if all(key[(start + i) % len(key)] == s for i, s in enumerate(stream)):
                        found = key
                        break
                if found is None:
                    # A key that repeats inside the prefix confirms itself.
                    for size in range(2, len(stream) - 1):
                        if all(stream[i] == stream[i % size] for i in range(len(stream))):
                            found = bytes(stream[(i - start) % size] for i in range(size))
                            break
                if found:
                    steps = (_vigenere_label(found),)
                    text = vigenere(match.group(), found, start)
                    return Solution(finder.find_known(text, steps), [Decoded(text, steps)])
    return Solution([], [])


_FREQUENCY = [decode.LETTERS[chr(c)] for c in LOWER]


def _vigenere_from_statistics(data: bytes) -> Optional[Decoded]:
    letters = [c - 97 for c in re.sub(rb"[^a-z]", b"", data.lower())][:4000]
    best = None
    for size in range(2, MAX_KEY + 1):
        if len(letters) < 12 * size:
            break
        key = bytearray()
        for column in (letters[i::size] for i in range(size)):
            counts = Counter(column)
            key.append(97 + max(range(26), key=lambda shift: sum(
                n * _FREQUENCY[(c - shift) % 26] for c, n in counts.items())))
        out = vigenere(data, bytes(key))
        score = english(out)
        # A longer key always fits a little better, so it must earn its place.
        if best is None or score > best[0] * 1.08:
            best = score, _period(bytes(key)), out
    return Decoded(best[2], (_vigenere_label(best[1]),)) if best else None


# ---- XOR ----

_PNG_START = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"


def _xor_label(key: bytes) -> str:
    text = key.decode("latin-1")
    readable = all(32 < k < 127 for k in key)
    return f"XOR, key {text!r}" if readable else f"XOR, key 0x{key.hex()}"


def solve_xor(data: bytes, finder: FlagFinder, words: Iterable[str] = (),
              deadline: Optional[float] = None) -> Solution:
    """Break single-byte and repeating-key XOR."""
    data = data[:MAX_XOR]
    if len(data) < 4:
        return Solution([], [])
    readable: List[Tuple[float, Decoded]] = []
    lucky: List[Solution] = []

    def test(key: bytes) -> Optional[Solution]:
        out = xor(data, key)
        steps = (_xor_label(key),)
        flags = finder.find_known(out, steps)
        strong = [f for f in flags if f.text.find("{") >= 4 or finder.custom]
        if (strong and is_text(out)) or signature(out[:512], strong_only=True):
            return Solution(flags, [Decoded(out, steps)])
        # A short prefix such as CTF, or a flag surrounded by garbage, may be
        # chance, so look for something better first.
        flags = flags if is_text(out) else strong
        if flags:
            lucky.append(Solution(flags, [Decoded(out, steps)]))
        if is_text(out) and out.isascii() and len(out) >= 8 and english(out) >= READABLE:
            readable.append((english(out), Decoded(out, steps)))
        return None

    def late() -> bool:
        return deadline is not None and time.monotonic() > deadline

    for value in range(1, 256):
        if late():
            return Solution([], [])
        found = test(bytes([value]))
        if found:
            return found

    # The start of a flag or PNG reveals the start of the key.
    for start in [p + b"{" for p in finder.prefixes] + [_PNG_START]:
        stream = xor(data[:len(start)], start[:len(data)])
        for size in range(2, len(stream) + 1):
            if any(stream[i] != stream[i % size] for i in range(len(stream))):
                continue
            out = xor(data, stream[:size])
            steps = (_xor_label(stream[:size]),)
            if start is _PNG_START:
                if b"IEND" in out:
                    return Solution(finder.find_known(out, steps), [Decoded(out, steps)])
            elif is_text(out) and (match := finder.known.match(out)):
                # A key as long as the prefix always fits the prefix, so the
                # flag has to account for all of the text instead.
                if size == len(stream) and match.end() < len(out.rstrip()):
                    continue
                return Solution(finder.find_known(out, steps), [Decoded(out, steps)])

    for word in [*words, *COMMON]:
        if late():
            return Solution([], [])
        found = test(word.encode("utf-8", "replace"))
        if found:
            return found

    for key in _xor_keys(data):
        found = test(key)
        if found:
            return found
    if readable:
        best = max(readable, key=lambda pair: pair[0])[1]
        return Solution(finder.find(best.data, best.steps), [best])
    return lucky[0] if lucky else Solution([], [])


_BYTE_SCORE = [-20.0] * 256
for _c in range(32, 127):
    _BYTE_SCORE[_c] = decode.LETTERS.get(chr(_c).lower(), 0.3) * (0.6 if 65 <= _c <= 90 else 1)
for _c in (9, 10, 13):
    _BYTE_SCORE[_c] = 0.3


def _xor_keys(data: bytes) -> Iterator[bytes]:
    """Guess repeating keys from letter statistics."""
    sample = data[:4000]
    sizes = []
    for size in range(2, min(40, len(sample) // 10) + 1):
        shifted = xor(sample[size:], sample[:-size])
        difference = bin(int.from_bytes(shifted, "big")).count("1") / len(shifted)
        if difference < 3.6:  # bits per byte: random data gives 4, text about 3 or less
            sizes.append((difference, size))
    for _, size in sorted(sizes)[:6]:
        key = bytearray()
        for i in range(size):
            counts = Counter(sample[i::size])
            key.append(max(range(256), key=lambda k: sum(
                n * _BYTE_SCORE[c ^ k] for c, n in counts.items())))
        if any(key):
            yield _period(bytes(key))


def raw_forms(data: bytes) -> Iterator[Tuple[Tuple[str, ...], bytes]]:
    """Encrypted bytes are usually written as hex or similar; undo that."""
    text = data.strip()
    if not is_text(text):
        yield (), data
        return
    lines = [text] + (text.splitlines() if b"\n" in text else [])
    for line in lines[:50]:
        # Accept "ciphertext: 1a2b3c" and "c = 1a2b3c".
        for part in dict.fromkeys((line, re.split(rb"[:=]\s*", line, maxsplit=1)[-1])):
            for label, decoder in (("binary", decode.from_binary), ("hex", decode.from_hex),
                                   ("decimal", decode.from_decimal),
                                   ("Base64", decode.from_base64)):
                out = decoder(part.strip().strip(b"\"'"))
                if out and len(out) >= 4:
                    yield (label,), out
                    break


# ---- Entry points ----

def solve(data: bytes, finder: FlagFinder, words: Iterable[str] = (),
          deadline: Optional[float] = None) -> Solution:
    """Try everything here on one piece of data."""
    words = list(words)
    flags: List[Flag] = []
    decoded: List[Decoded] = []

    def keep(solution: Solution, steps: Tuple[str, ...]) -> bool:
        flags.extend(f._replace(steps=steps + f.steps) for f in solution.flags)
        decoded.extend(Decoded(d.data, steps + d.steps) for d in solution.decoded)
        return any(f.likely for f in solution.flags)

    if is_text(data) and len(data) <= MAX_TEXT:
        if keep(solve_letters(data, finder, words), ()):
            return Solution(flags, decoded[-1:])
    for steps, raw in raw_forms(data):
        if deadline is not None and time.monotonic() > deadline:
            break
        if keep(solve_xor(raw, finder, words, deadline), steps):
            return Solution(flags, decoded[-1:])
    return Solution(flags, decoded)


def with_key(data: bytes, key: str, finder: FlagFinder) -> Solution:
    """Decrypt with a key the user already has."""
    results = []
    if re.fullmatch(r"-?\d+", key):
        results.append(Decoded(affine(data, 1, -int(key)), (f"Caesar, shift {key}",)))
    if key.isascii() and key.isalpha():
        results.append(Decoded(vigenere(data, key.encode()), (_vigenere_label(key.encode()),)))
    raw_key = (bytes.fromhex(key[2:]) if re.fullmatch(r"0x([0-9a-fA-F]{2})+", key)
               else key.encode())
    for steps, raw in [*raw_forms(data)][:1] or [((), data)]:
        results.append(Decoded(xor(raw, raw_key), steps + (_xor_label(raw_key),)))
    flags = [f for d in results for f in finder.find(d.data, d.steps)]
    results = [d for d in results if is_text(d.data) or signature(d.data, strong_only=True)]
    return Solution(flags, sorted(results, key=lambda d: english(d.data), reverse=True))


@last_resort("text", "unknown")
def break_cipher(engine: Engine, item: Item) -> None:
    solution = solve(item.data, engine.finder, engine.words(), engine.deadline)
    engine.report.flags += [f._replace(steps=item.steps + f.steps) for f in solution.flags]
    for found in solution.decoded:
        steps = item.steps + found.steps
        if not is_text(found.data):
            engine.add(found.data, steps)
        else:
            engine.report.decoded.append(Decoded(found.data, steps))
