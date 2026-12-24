"""Find flags in bytes."""

from __future__ import annotations

import codecs
import re
from typing import List, NamedTuple, Optional, Tuple


class Flag(NamedTuple):
    text: str
    likely: bool            # False: flag-shaped, but not a known format
    steps: Tuple[str, ...]  # how it was found


_BODY = rb"[^{}\x00-\x1f\x7f-\xff]{1,200}"
_KNOWN = re.compile(
    rb"(?i)(?<![a-z0-9_])(?:[a-z0-9_]{0,20}ctf|flag|htb|thm)\{" + _BODY + rb"\}")
_SHAPED = re.compile(
    rb"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,19}\{[A-Za-z0-9_!@#$%^&*?+=.\-]{4,100}\}")

_ROT13 = bytes.maketrans(
    bytes(range(256)),
    codecs.encode(bytes(range(256)).decode("latin-1"), "rot13").encode("latin-1"))


def rot13(data: bytes) -> bytes:
    return data.translate(_ROT13)


class FlagFinder:
    """Matches known flag formats, or only the one given by the user."""

    def __init__(self, spec: Optional[str] = None):
        self.custom = spec is not None
        self.known = _compile(spec) if spec is not None else _KNOWN

    def find(self, data: bytes, steps: Tuple[str, ...] = (), shaped: bool = True) -> List[Flag]:
        found = [Flag(_text(m.group()), True, steps)
                 for m in self.known.finditer(data) if m.group()]
        if not found and shaped and not self.custom:
            found = [Flag(_text(m.group()), False, steps) for m in _SHAPED.finditer(data)]
        return found

    def scan(self, data: bytes, steps: Tuple[str, ...] = ()) -> List[Flag]:
        """Look for flags as-is, then in the disguises that need no decoding."""
        found = self.find(data, steps)
        views = [("ROT13", rot13(data)), ("reverse", data[::-1])]
        if b"\x00" in data:
            # UTF-16 text is ASCII with a null after (or before) each character.
            views += [("UTF-16 text", data[0::2]), ("UTF-16 text", data[1::2])]
        for label, view in views:
            found += self.find(view, steps + (label,), shaped=False)
        return found


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def _compile(spec: str) -> "re.Pattern[bytes]":
    """Turn 'picoCTF', 'picoCTF{}' or 'picoCTF{.*}' into a pattern; else use as a regex."""
    simple = re.fullmatch(r"([\w\-]+)(?:\{(?:\.[*+]\??)?\})?", spec)
    if simple:
        return re.compile(re.escape(simple.group(1)).encode() + rb"\{" + _BODY + rb"\}")
    try:
        return re.compile(spec.encode())
    except re.error as err:
        raise ValueError(f"invalid flag format {spec!r}: {err}") from None
