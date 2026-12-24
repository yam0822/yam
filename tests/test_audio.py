import base64
import math
import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import FLAG, hide_bits, likely, run, solve
from yam_ctf import audio, decode

MORSE = {v: k for k, v in decode._MORSE.items()}
RANDOM = random.Random(4)


def wav(data, channels=1, rate=8000, width=2):
    form = struct.pack("<HHIIHH", 1, channels, rate, rate * channels * width, channels * width,
                       width * 8)
    body = b"WAVEfmt " + struct.pack("<I", 16) + form + b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", len(body)) + body


def tone(seconds, pitch=600, rate=8000, volume=12000):
    return b"".join(struct.pack("<h", int(volume * math.sin(2 * math.pi * pitch * i / rate))
                                + RANDOM.randrange(-200, 200)) for i in range(int(seconds * rate)))


def beeps(text, dot=0.06):
    silence = {n: tone(dot * n, volume=0) for n in (1, 3, 7)}
    words = []
    for word in text.split():
        words.append(silence[3].join(
            silence[1].join(tone(dot * (3 if s == "-" else 1)) for s in MORSE[c]) for c in word))
    return silence[3] + silence[7].join(words) + silence[3]


class HiddenBits(unittest.TestCase):
    def test_challenges(self):
        noise = bytes(RANDOM.randrange(256) for _ in range(6000))
        samples = bytearray(noise)
        samples[0::2] = hide_bits(noise[0::2], FLAG)
        left = bytearray(noise)
        left[0::4] = hide_bits(noise[0::4], base64.b64encode(FLAG))
        for name, data in {"every byte": wav(hide_bits(noise, FLAG)),
                           "every sample": wav(bytes(samples)),
                           "left channel": wav(bytes(left), channels=2),
                           "8-bit": wav(hide_bits(noise, FLAG), width=1)}.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])


class Listening(unittest.TestCase):
    def test_morse(self):
        report = solve(wav(beeps("THE KEY IS LEMON 42")))
        self.assertIn("THE KEY IS LEMON 42", " ".join(report.notes))

    def test_other_sound_is_not_morse(self):
        melody = b"".join(tone(RANDOM.uniform(0.05, 0.6), RANDOM.choice((300, 440, 700)),
                               volume=RANDOM.choice((0, 3000, 12000))) for _ in range(20))
        for data in (tone(2), bytes(20000), melody):
            self.assertNotIn("Morse", " ".join(solve(wav(data)).notes))

    def test_spectrogram_shows_the_right_pitch(self):
        samples = audio._mono(audio.read_wav(wav(tone(1, pitch=2000))), 1)
        from yam_ctf.images import _header, _png_samples
        image = audio.spectrogram(samples)
        width = _header(image).width
        pixels = _png_samples(image)["g"]
        column = pixels[width // 2::width]
        self.assertAlmostEqual(255 - column.index(max(column)), 2000 / 8000 * 512, delta=2)

    def test_spectrogram_is_saved(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = os.path.join(folder, "a.wav"), os.path.join(folder, "out")
            Path(source).write_bytes(wav(tone(0.5)))
            run(source, "-o", target)
            self.assertIn("001-spectrogram.png", os.listdir(target))

    @unittest.skipUnless(shutil.which("ffmpeg"), "needs ffmpeg")
    def test_mp3(self):
        done = subprocess.run(["ffmpeg", "-v", "error", "-i", "pipe:0", "-f", "mp3", "pipe:1"],
                              input=wav(beeps("HELLO WORLD")), stdout=subprocess.PIPE, check=True)
        self.assertIn("HELLO WORLD", " ".join(solve(done.stdout).notes))

    def test_damaged(self):
        good = wav(tone(0.1))
        for data in (good[:20], good[:44], good[:60], wav(b""), wav(b"abc", rate=0),
                     wav(tone(0.1), channels=0), wav(tone(0.1), width=3), wav(tone(0.1), width=4)):
            solve(data)  # must not raise


if __name__ == "__main__":
    unittest.main()
