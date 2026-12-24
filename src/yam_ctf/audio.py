"""Hidden data, Morse code and spectrograms in audio."""

from __future__ import annotations

import cmath
import math
import re
import shutil
import struct
import subprocess
import sys
import zlib
from array import array
from typing import Iterator, List, NamedTuple, Optional, Tuple

from .decode import from_morse
from .engine import Engine, Item, check, last_resort
from .identify import signature
from .images import pack_bits

MAX_HIDDEN = 4_000_000     # bytes of audio searched for hidden bits
MAX_SECONDS = 600


class Wav(NamedTuple):
    channels: int
    rate: int
    width: int     # bytes per sample
    data: bytes


def read_wav(data: bytes) -> Optional[Wav]:
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    position, form = 12, None
    while position + 8 <= len(data):
        kind, size = data[position:position + 4], struct.unpack("<I", data[position + 4:position + 8])[0]
        body = data[position + 8:position + 8 + size]
        if kind == b"fmt " and len(body) >= 16:
            _, channels, rate, _, _, bits = struct.unpack("<HHIIHH", body[:16])
            form = channels, rate, bits // 8
        elif kind == b"data" and form and all(form) and form[2] <= 4:
            return Wav(*form, body)
        position += 8 + size + size % 2
    return None


@check("media")
def hidden_audio_bits(engine: Engine, item: Item) -> None:
    wav = read_wav(item.data)
    if not wav:
        return
    data, width = wav.data[:MAX_HIDDEN], wav.width
    views = [("every byte", data)]
    if width > 1:
        views.append(("samples", data[0::width]))
    if wav.channels == 2:
        views += [("left channel", data[0::width * 2]), ("right channel", data[width::width * 2])]
    for label, view in views:
        for bits, name in ((1, "bit 1"), (2, "bits 1-2")):
            for order, stream in pack_bits(view, bits):
                steps = item.steps + (f"audio {name}, {label}{order}",)
                engine.report.flags += engine.finder.find_known(stream, steps)
                if signature(stream, strong_only=True):
                    engine.add(stream, steps)
                text = re.match(rb"[\x20-\x7e\r\n\t]{10,}", stream)
                if text and len(set(text.group())) >= 5:
                    engine.add(text.group(), steps)


def _mono(wav: Wav, step: int) -> List[int]:
    """One channel as signed numbers, keeping every `step`th sample."""
    size = wav.width * wav.channels
    data = wav.data[:size * wav.rate * MAX_SECONDS]
    data = data[:len(data) // size * size]
    if wav.width == 1:
        return [value - 128 for value in data[::size * step]]
    if wav.width == 3:
        pairs = bytearray(len(data) // size * 2)
        pairs[0::2], pairs[1::2] = data[1::size], data[2::size]
    else:
        pairs = bytearray(len(data) // size * 2)
        pairs[0::2], pairs[1::2] = data[wav.width - 2::size], data[wav.width - 1::size]
    samples = array("h", bytes(pairs))
    if sys.byteorder == "big":
        samples.byteswap()
    return list(samples[::step])


def _decoded_audio(item: Item, seconds: float) -> Optional[Wav]:
    """Read a WAV, or convert another format with ffmpeg."""
    if item.kind.ext == "wav":
        return read_wav(item.data)
    if item.kind.ext not in ("mp3", "ogg", "flac") or not shutil.which("ffmpeg"):
        return None
    try:
        done = subprocess.run(["ffmpeg", "-v", "error", "-i", "pipe:0", "-t", str(MAX_SECONDS),
                               "-ac", "1", "-ar", "22050", "-f", "s16le", "pipe:1"],
                              input=item.data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=max(0.1, min(15, seconds)))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return Wav(1, 22050, 2, done.stdout) if done.stdout else None


# ---- Morse code ----

def morse_from_sound(samples: List[int], rate: float) -> str:
    """Turn beeps into dots and dashes. Returns "" if it does not sound like Morse code."""
    window = max(1, int(rate / 100))
    levels = [max(samples[i:i + window]) - min(samples[i:i + window])
              for i in range(0, len(samples) - window, window)]
    if not levels or max(levels) < 20:
        return ""
    limit = max(levels) * 0.35
    runs: List[List] = []
    for on in (level > limit for level in levels):
        if runs and runs[-1][0] == on:
            runs[-1][1] += 1
        else:
            runs.append([on, 1])
    while runs and not runs[0][0]:
        runs.pop(0)
    while runs and not runs[-1][0]:
        runs.pop()
    beeps = sorted(n for on, n in runs if on)
    if len(beeps) < 5 or beeps[0] < 2:
        return ""
    # Dots and dashes differ threefold, so split at the widest relative gap.
    ratio, split = max((beeps[i + 1] / beeps[i], i) for i in range(len(beeps) - 1))
    if ratio < 1.8:
        return ""
    dot = sum(beeps[:split + 1]) / (split + 1)
    if beeps[-1] > dot * 5 or beeps[split] > dot * 1.8:
        return ""  # uneven beeps are speech or music
    out = []
    for on, length in runs:
        if on:
            out.append("-" if length > dot * 2 else ".")
        elif length > dot * 5:
            out.append(" / ")
        elif length > dot * 2:
            out.append(" ")
    return "".join(out)


# ---- Spectrogram ----

SIZE = 512


def _fft(values: List[complex]) -> List[complex]:
    if len(values) == 1:
        return values
    even, odd = _fft(values[0::2]), _fft(values[1::2])
    turned = [w * x for w, x in zip(_TWIDDLES[len(values)], odd)]
    return [a + b for a, b in zip(even, turned)] + [a - b for a, b in zip(even, turned)]


_TWIDDLES = {n: [cmath.exp(-2j * math.pi * k / n) for k in range(n // 2)]
             for n in (2 ** p for p in range(1, 10))}
_WINDOW = [0.5 - 0.5 * math.cos(2 * math.pi * i / SIZE) for i in range(SIZE)]


def spectrogram(samples: List[int], columns: int = 900) -> bytes:
    """Draw a grayscale PNG: time runs across, pitch goes up."""
    columns = min(columns, max(1, len(samples) // (SIZE // 4)))
    hop = max(1, (len(samples) - SIZE) // columns)
    levels = []
    for start in range(0, len(samples) - SIZE + 1, hop):
        block = [s * w for s, w in zip(samples[start:start + SIZE], _WINDOW)]
        levels.append([math.log10(abs(v) + 1) for v in _fft(block)[:SIZE // 2]])
    top = max(map(max, levels)) or 1
    rows = b"".join(
        b"\x00" + bytes(max(0, min(255, int(255 * (1 - (top - column[y]) / 4)))) for column in levels)
        for y in reversed(range(SIZE // 2)))

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", len(levels), SIZE // 2, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


@last_resort("media")
def listen(engine: Engine, item: Item) -> None:
    wav = _decoded_audio(item, engine.time_left())
    if not wav:
        if item.kind.ext in ("mp3", "ogg", "flac"):
            engine.report.note("ffmpeg is needed to listen to this audio (see: yam doctor).")
        return
    step = max(1, wav.rate // 8000)
    morse = morse_from_sound(_mono(wav, step), wav.rate / step)
    text = from_morse(morse.encode()) if morse else None
    if text:
        engine.report.note("The audio contains Morse code: " + text.decode())
        engine.clues += [text.decode(), text.decode().lower()]
        engine.add(text, item.steps + ("Morse code in the audio",))
    if engine.time_left() > 5:
        samples = _mono(wav, max(1, wav.rate // 44100))
        if len(samples) >= SIZE * 2:
            engine.report.extras.append(("spectrogram.png", spectrogram(samples)))
            engine.report.note("A spectrogram was drawn, since audio can hide pictures or text. "
                               "Save it with -o and look at it.")
