"""The solving loop: identify, run checks, queue whatever turns up, repeat.

A check is a function taking (engine, item). It reports through engine.report
and calls engine.add() for new data worth examining. Decorate it with @check,
or with @last_resort if it guesses or is slow: those run only when everything
else has finished without finding a flag.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Callable, List, Optional, Tuple

from . import decode
from .flags import Flag, FlagFinder
from .identify import Kind, identify, is_text


@dataclass
class Limits:
    seconds: float = 30.0
    depth: int = 50               # layers of files inside files
    items: int = 1000             # blobs examined
    total_bytes: int = 200_000_000  # data produced by unpacking and decoding


@dataclass
class Item:
    data: bytes
    kind: Kind
    steps: Tuple[str, ...] = ()
    name: str = ""                # from an archive, so not to be trusted

    def after(self, step: str) -> "Item":
        """The same data, with one more step on its route."""
        return replace(self, steps=self.steps + (step,))


@dataclass
class Report:
    kind: Kind
    flags: List[Flag] = field(default_factory=list)
    decoded: List[decode.Decoded] = field(default_factory=list)
    examined: List[Item] = field(default_factory=list)
    metadata: str = ""
    notes: List[str] = field(default_factory=list)
    summary: List[str] = field(default_factory=list)
    extras: List[Tuple[str, bytes]] = field(default_factory=list)  # for the user to look at

    def likely(self) -> List[Flag]:
        return [f for f in self.flags if f.likely]

    def possible(self) -> List[Flag]:
        return [f for f in self.flags if not f.likely]

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


Check = Callable[["Engine", Item], None]
Registry = List[Tuple[Optional[set], Check]]
CHECKS: Registry = []
LAST_RESORTS: Registry = []


def _registrar(registry: Registry, categories: Tuple[str, ...]) -> Callable[[Check], Check]:
    def register(function: Check) -> Check:
        registry.append((set(categories) or None, function))
        return function
    return register


def check(*categories: str) -> Callable[[Check], Check]:
    """Register a check for some categories, or for everything if none given."""
    return _registrar(CHECKS, categories)


def last_resort(*categories: str) -> Callable[[Check], Check]:
    """Like check, but for guessing: runs only if no flag has turned up."""
    return _registrar(LAST_RESORTS, categories)


class Engine:
    def __init__(self, finder: Optional[FlagFinder] = None, limits: Optional[Limits] = None,
                 wordlist: Optional[str] = None, keep_going: bool = False):
        self.finder = finder or FlagFinder()
        self.limits = limits or Limits()
        self.wordlist = wordlist
        self.keep_going = keep_going  # run the last resorts even after finding a flag

    def solve(self, data: bytes) -> Report:
        self.deadline = time.monotonic() + self.limits.seconds
        self.produced = 0
        self.report = Report(identify(data))
        self.seen = {data}
        self.queue = deque([Item(data, self.report.kind)])
        self.clues: List[str] = []    # extra text that might contain a password
        tried = set()
        while self._run_checks() and self._run_last_resorts(tried):
            pass
        self.report.flags = _rank(self.report.flags)
        return self.report

    def _run_checks(self) -> bool:
        """Empty the queue. False when a limit was hit."""
        while self.queue:
            if len(self.report.examined) >= self.limits.items:
                self.report.note(f"Stopped after examining {self.limits.items} items.")
                return False
            item = self.queue.popleft()
            self.report.examined.append(item)
            for categories, function in CHECKS:
                if self.out_of_time():
                    break
                if categories is None or item.kind.category in categories:
                    function(self, item)
            if self._time_is_up():
                return False
        return True

    def _run_last_resorts(self, tried: set) -> bool:
        """Run these until one queues something new. False when there is nothing left."""
        for categories, function in LAST_RESORTS:
            for index, item in enumerate(self.report.examined):
                if (function, index) in tried:
                    continue
                if categories is not None and item.kind.category not in categories:
                    continue
                if self.report.likely() and not self.keep_going:
                    return False
                tried.add((function, index))
                function(self, item)
                if self._time_is_up():
                    return False
                if self.queue:
                    return True
        return False

    def _time_is_up(self) -> bool:
        if self.out_of_time():
            self.report.note(f"Stopped at the {self.limits.seconds:g} second time limit; "
                             "raise it with --time.")
            return True
        return False

    def time_left(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def words(self) -> List[str]:
        """Words seen so far. Challenges often leave a password or key lying around."""
        texts = [item.data[:100_000].decode("utf-8", "replace")
                 for item in self.report.examined if item.kind.category == "text"]
        texts += [d.data[:100_000].decode("utf-8", "replace") for d in self.report.decoded]
        words = {}
        for text in texts + self.clues + [self.report.metadata]:
            for word in re.findall(r"\S{2,60}", text):
                trimmed = word.strip(".,;:!?\"'`()[]<>")
                for form in (word, trimmed, *re.split("[:=]", trimmed)[1:]):
                    if len(form) > 1:
                        words[form] = None
                if len(words) > 5000:
                    return list(words)
        return list(words)

    def out_of_time(self) -> bool:
        return time.monotonic() > self.deadline

    def budget(self) -> int:
        return max(0, self.limits.total_bytes - self.produced)

    def add(self, data: bytes, steps: Tuple[str, ...], name: str = "") -> None:
        if not data or data in self.seen:
            return
        if len(steps) > self.limits.depth:
            self.report.note(f"Stopped at {self.limits.depth} nested layers.")
        elif len(data) > self.budget():
            self.report.note("Stopped unpacking: the size limit was reached.")
        else:
            self.produced += len(data)
            self.seen.add(data)
            self.queue.append(Item(data, identify(data), steps, name))


def _rank(flags: List[Flag]) -> List[Flag]:
    """Drop duplicates, keeping the simplest route to each flag; best first."""
    best = {}
    for flag in sorted(flags, key=lambda f: (not f.likely, len(f.steps))):
        best.setdefault(flag.text, flag)
    # Raw data can glue other text onto a flag: "txtpicoCTF{x}" next to "picoCTF{x}".
    return [f for f in best.values()
            if not any(f.text != other and f.text.endswith(other) for other in best)]


# ---- Checks ----

@check()
def scan_for_flags(engine: Engine, item: Item) -> None:
    engine.report.flags += engine.finder.scan(item.data, item.steps)


@check("compressed")
def unpack_stream(engine: Engine, item: Item) -> None:
    result = decode.decompress(item.data, min(decode.MAX_OUTPUT, engine.budget()))
    if result is None:
        engine.report.note(f"Could not unpack the {item.kind.name}.")
        return
    if not result.complete:
        engine.report.note(f"The {item.kind.name} was only partly unpacked "
                           "(damaged, or over the size limit).")
    engine.add(result.data, item.steps + (f"unpack {item.kind.name}",))


@check("image", "pdf", "media", "office", "executable")
def read_metadata(engine: Engine, item: Item) -> None:
    if not shutil.which("exiftool"):
        engine.report.note("exiftool is not installed, so metadata was skipped (see: yam doctor).")
        return
    remaining = max(1.0, engine.deadline - time.monotonic())
    try:
        # Reading from stdin means the file name can never be taken as an option.
        done = subprocess.run(["exiftool", "-a", "-s", "-G1", "-"], input=item.data,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=min(15.0, remaining))
    except (OSError, subprocess.TimeoutExpired):
        engine.report.note("exiftool did not finish, so metadata was skipped.")
        return
    if not item.steps:
        engine.report.metadata = done.stdout.decode("utf-8", "replace")
    steps = item.steps + ("metadata",)
    engine.report.flags += engine.finder.scan(done.stdout, steps)
    for line in done.stdout.splitlines():
        _name, _, value = line.partition(b":")
        _decode_tokens(engine, value.strip(), steps)


_TOKENS = re.compile(
    rb"(?:[01]{7,8}[ ,]){3,}[01]{7,8}"               # spaced binary
    rb"|(?:(?:0x|\\x)?[0-9a-fA-F]{2}[ ,:]){7,}(?:0x|\\x)?[0-9a-fA-F]{2}"  # spaced hex
    rb"|(?:\\x[0-9a-fA-F]{2}){6,}"
    rb"|[A-Za-z0-9+/_\-]{12,}={0,6}")
_BASE64_BLOCK = re.compile(rb"(?:[A-Za-z0-9+/]{40,100}\r?\n)+[A-Za-z0-9+/]+={0,2}")
_STRINGS = re.compile(rb"[\x20-\x7e]{8,}")
MAX_TOKENS = 15000
MAX_LINES = 300


@check()
def decode_text(engine: Engine, item: Item) -> None:
    """Try the whole text, then each line, then anything that looks encoded."""
    if item.kind.category == "compressed":
        return
    for match in _BASE64_BLOCK.finditer(item.data):  # such as an email attachment
        out = decode.from_base64(match.group())
        if out and decode.believable(out):
            engine.add(out, item.steps + ("Base64 block",))
    if is_text(item.data):
        if len(item.data) <= decode.MAX_TEXT:
            _keep(engine, decode.search(item.data, engine.finder, deadline=engine.deadline,
                                        max_layers=engine.limits.depth), item.steps)
        lines = [ln.strip() for ln in item.data.splitlines()]
        for line in lines[:MAX_LINES]:
            if 8 <= len(line) <= 10_000 and line != item.data.strip():
                try_decode(engine, line, item.steps)
        _decode_tokens(engine, item.data, item.steps)
    else:
        text = b"\n".join(_STRINGS.findall(item.data))
        _decode_tokens(engine, text, item.steps + ("strings",))


def _decode_tokens(engine: Engine, text: bytes, steps: Tuple[str, ...]) -> None:
    tokens = {}
    for match in _TOKENS.finditer(text):
        token = match.group()
        tokens[token] = None
        # "/" is valid Base64 but also separates URL and path components.
        if b"/" in token:
            tokens.update((part, None) for part in token.split(b"/") if len(part) >= 12)
        if len(tokens) >= MAX_TOKENS:
            engine.report.note(f"Only the first {MAX_TOKENS} encoded-looking strings were tried.")
            break
    for token in tokens:
        try_decode(engine, token, steps)


def try_decode(engine: Engine, data: bytes, steps: Tuple[str, ...]) -> None:
    """Undo encodings on one string and keep whatever is convincing."""
    if engine.out_of_time():
        return
    # One transform is plenty here: this runs on thousands of strings.
    _keep(engine, decode.search(data, engine.finder, max_transforms=1, max_nodes=60,
                                max_layers=engine.limits.depth, deadline=engine.deadline),
          steps, fragment=True)


def _convincing(found: decode.Decoded) -> bool:
    """Could this fragment have decoded to readable text by chance? Thousands are tried."""
    if not re.fullmatch(rb"[\x20-\x7e\s]+", found.data) or len(set(found.data)) < 5:
        return False
    if any(label in found.steps for label, _ in decode.TRANSFORMS):
        return False
    return len(found.data) >= 12 or decode.english(found.data) >= decode.READABLE


def _keep(engine: Engine, result: decode.SearchResult, steps: Tuple[str, ...],
          fragment: bool = False) -> None:
    engine.report.flags += [f._replace(steps=steps + f.steps) for f in result.flags]
    if any(f.likely for f in result.flags):
        return
    known = {d.data for d in engine.report.decoded}
    for found in result.decoded:
        path = steps + found.steps
        if fragment and is_text(found.data) and not _convincing(found):
            continue
        if not is_text(found.data):
            engine.add(found.data, path)       # a hidden file: examine it too
        elif len(found.data) >= 6 and found.data not in known:
            engine.report.decoded.append(decode.Decoded(found.data, path))
            engine.add(found.data, path)       # it may be a cipher, or a clue


# Importing these registers their checks. The order is the order last resorts run
# in: cheap ones first, password cracking last.
from . import pcap, documents, rsa, ciphers, images, audio, binaries, archives  # noqa: E402,F401
