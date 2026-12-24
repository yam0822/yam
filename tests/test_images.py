import base64
import os
import random
import shutil
import struct
import subprocess
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from helpers import FLAG, chunk, hide_bits, likely, png, resize_png, solve
from yam_ctf import images

RANDOM = random.Random(1)


def noise(size):
    return bytes(RANDOM.randrange(256) for _ in range(size))


def bmp(samples, width, height):
    """24-bit BMP from top-down RGB samples."""
    pad = bytes(-width * 3 % 4)
    rows = b"".join(
        b"".join(samples[(y * width + x) * 3:(y * width + x) * 3 + 3][::-1] for x in range(width))
        + pad for y in reversed(range(height)))
    return (b"BM" + struct.pack("<IIIIiiHHIIiiII", 54 + len(rows), 0, 54, 40, width, height, 1, 24,
                                0, len(rows), 0, 0, 0, 0) + rows)


class HiddenBits(unittest.TestCase):
    def test_rgb(self):
        for name, message in (("plain", FLAG), ("base64", base64.b64encode(FLAG)),
                              ("length first", struct.pack(">I", 44) + base64.b64encode(FLAG))):
            with self.subTest(name):
                data = png(hide_bits(noise(60 * 40 * 3), message + b"\0"), 60, 40,
                           filters=(0, 1, 2, 3, 4))
                self.assertEqual(likely(data), [FLAG.decode()])

    def test_second_bit(self):
        self.assertEqual(likely(png(hide_bits(noise(7200), FLAG, bit=1), 60, 40)), [FLAG.decode()])

    def test_one_channel(self):
        pixels = bytearray(noise(7200))
        pixels[2::3] = hide_bits(pixels[2::3], FLAG)
        self.assertEqual(likely(png(bytes(pixels), 60, 40)), [FLAG.decode()])

    def test_grayscale_and_alpha(self):
        self.assertEqual(likely(png(hide_bits(noise(2400), FLAG), 60, 40, color=0)), [FLAG.decode()])
        self.assertEqual(likely(png(hide_bits(noise(9600), FLAG), 60, 40, color=6)), [FLAG.decode()])

    def test_bmp(self):
        self.assertEqual(likely(bmp(hide_bits(noise(61 * 40 * 3), FLAG), 61, 40)), [FLAG.decode()])

    def test_file_in_the_pixels(self):
        inner = png(noise(12), 2, 2) + base64.b64encode(FLAG)
        self.assertEqual(likely(png(hide_bits(noise(9000), inner), 60, 50)), [FLAG.decode()])

    def test_filters_decode_exactly(self):
        pixels = noise(30 * 20 * 4)
        for kind in range(5):
            with self.subTest(kind):
                found = images._png_samples(png(pixels, 30, 20, color=6, filters=(kind,)))
                self.assertEqual(found["r"], pixels[0::4])
                self.assertEqual(found["a"], pixels[3::4])

    def test_ordinary_images_have_no_hidden_text(self):
        for name, pixels in {"noise": noise(7200), "white": b"\xff" * 7200, "black": bytes(7200),
                             "stripes": b"\x00\x01\xff\xfe" * 1800}.items():
            with self.subTest(name):
                report = solve(png(pixels, 60, 40))
                self.assertEqual((report.flags, report.decoded, len(report.examined)), ([], [], 1))


class Repairs(unittest.TestCase):
    def setUp(self):
        self.pixels = noise(50 * 40 * 3)
        self.good = png(self.pixels, 50, 40)

    def fixed(self, data):
        return [item.data for item in solve(data).examined[1:]]

    def test_hidden_rows(self):
        self.assertIn(self.good, self.fixed(resize_png(self.good, 50, 20, fix_checksum=False)))
        self.assertIn(self.good, self.fixed(resize_png(self.good, 50, 20, fix_checksum=True)))

    def test_wrong_width(self):
        self.assertIn(self.good, self.fixed(resize_png(self.good, 33, 40, fix_checksum=False)))

    def test_broken_signatures(self):
        for name, data in {"signature": b"\x00" * 8 + self.good[8:],
                           "signature and chunk name": b"eC4RzBf\0\0\0\0\rC\"DR" + self.good[16:],
                           "missing signature": self.good[8:]}.items():
            with self.subTest(name):
                self.assertIn(self.good, self.fixed(data))

    def test_healthy_image_is_left_alone(self):
        self.assertEqual(self.fixed(self.good), [])

    def test_damaged_images(self):
        for data in (self.good[:20], self.good[:50], self.good[:200], b"BM" + bytes(60),
                     b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe0\xff\xff" + bytes(20),
                     resize_png(self.good, 0, 0, True), resize_png(self.good, 2**31, 2**31, True)):
            solve(data)  # must not raise

    def test_absurd_size_does_not_use_absurd_memory(self):
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        solve(resize_png(self.good, 2**31, 2**31, True))
        self.assertLess(tracemalloc.get_traced_memory()[1], 50_000_000)


class Leftovers(unittest.TestCase):
    def test_after_png(self):
        self.assertEqual(likely(png(bytes(12), 2, 2) + b"\n" + FLAG[::-1]), [FLAG.decode()])
        self.assertEqual(likely(png(bytes(12), 2, 2) + base64.b32encode(FLAG)), [FLAG.decode()])

    def test_after_jpeg_with_thumbnail(self):
        thumb = b"\xff\xd8\xff\xdb\x00\x02\xff\xd9"
        jpeg = (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(thumb) + 2) + thumb
                + b"\xff\xda\x00\x02" + b"\x11\x22\xff\x00\x33" + b"\xff\xd9")
        self.assertEqual(images._image_end(jpeg + b"extra"), len(jpeg))

    def test_custom_chunk(self):
        good = png(bytes(12), 2, 2)
        data = good[:33] + chunk(b"flAg", base64.b64encode(FLAG)) + good[33:]
        self.assertEqual(likely(data), [FLAG.decode()])


@unittest.skipUnless(shutil.which("steghide"), "needs steghide")
class Steghide(unittest.TestCase):
    def test_passwords(self):
        for password in ("", "dragon"):
            with self.subTest(password), tempfile.TemporaryDirectory() as folder:
                Path(folder, "c.bmp").write_bytes(bmp(noise(120 * 90 * 3), 120, 90))
                Path(folder, "secret").write_bytes(FLAG)
                subprocess.run(["steghide", "embed", "-q", "-cf", "c.bmp", "-ef", "secret", "-p",
                                password], cwd=folder, check=True)
                data = Path(folder, "c.bmp").read_bytes()
                self.assertEqual(likely(data), [FLAG.decode()])


if __name__ == "__main__":
    unittest.main()
