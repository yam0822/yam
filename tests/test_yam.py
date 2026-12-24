"""Practice challenges with known flags, plus the ways yam could go wrong."""

import base64
import bz2
import contextlib
import gzip
import io
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from yam_ctf import cheats, cli, decode  # noqa: E402
from yam_ctf.engine import Engine, Limits  # noqa: E402
from yam_ctf.flags import FlagFinder, rot13  # noqa: E402
from yam_ctf.identify import identify  # noqa: E402

FLAG = b"picoCTF{pr4ctice_m4kes_perfect}"
NOISE = bytes(range(256)) * 8

MORSE = {v: k for k, v in decode._MORSE.items()}


def solve(data, spec=None, **limits):
    return Engine(FlagFinder(spec), Limits(**limits)).solve(data)


def likely(data, spec=None, **limits):
    return [f.text for f in solve(data, spec, **limits).likely()]


def png(comment):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
            + chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(comment))
            + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b""))


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class Challenges(unittest.TestCase):
    """Each of these is a whole challenge: bytes in, flag out."""

    CASES = {
        "plain": FLAG,
        "hidden in a binary": NOISE + FLAG + NOISE,
        "base64": base64.b64encode(FLAG),
        "base64 without padding": base64.b64encode(FLAG).rstrip(b"="),
        "base64 wrapped over lines": base64.encodebytes(b"some filler text " * 9 + FLAG),
        "base32": base64.b32encode(FLAG),
        "base85": base64.b85encode(FLAG),
        "ascii85": base64.a85encode(FLAG, adobe=True),
        "hex": FLAG.hex().encode(),
        "hex with spaces": FLAG.hex(" ").encode(),
        "hex with \\x": b"".join(b"\\x%02x" % c for c in FLAG),
        "binary": b" ".join(b"%s" % format(c, "08b").encode() for c in FLAG),
        "binary, 7 bits": "".join(format(c, "07b") for c in FLAG).encode(),
        "decimal": b" ".join(b"%d" % c for c in FLAG),
        "octal": b" ".join(b"%o" % c for c in FLAG),
        "url": b"".join(b"%%%02x" % c for c in FLAG),
        "html": b"".join(b"&#%d;" % c for c in FLAG),
        "rot13": rot13(FLAG),
        "reversed": FLAG[::-1],
        "reversed base64": base64.b64encode(FLAG)[::-1],
        "rot13 of base64": rot13(base64.b64encode(FLAG)),
        "utf-16": FLAG.decode().encode("utf-16"),
        "gzip": gzip.compress(FLAG),
        "bzip2": bz2.compress(FLAG),
        "xz": lzma.compress(FLAG),
        "gzip in base64 in gzip": gzip.compress(base64.b64encode(gzip.compress(FLAG))),
        "hex, base64, base32": base64.b32encode(base64.b64encode(FLAG.hex().encode())),
        "encoded string in a binary": NOISE + b"\x00key=" + base64.b64encode(FLAG) + b"\x00" + NOISE,
        "encoded string in prose": b"The password is " + base64.b64encode(FLAG) + b" so keep it safe.",
        "encoded string in a url": b"see https://example.com/" + base64.b64encode(FLAG) + b" now",
        "one encoded line of many": b"hello\nnothing here\n" + base64.b32encode(FLAG) + b"\nbye\n",
    }

    def test_challenges(self):
        for name, data in self.CASES.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])

    def test_thirty_layers_of_base64(self):
        data = FLAG
        for _ in range(30):
            data = base64.b64encode(data)
        self.assertEqual(likely(data), [FLAG.decode()])

    @unittest.skipUnless(shutil.which("exiftool"), "needs exiftool")
    def test_metadata(self):
        for name, comment in (("plain", FLAG), ("base64", base64.b64encode(FLAG))):
            with self.subTest(name):
                self.assertEqual(likely(png(comment)), [FLAG.decode()])

    def test_morse(self):
        text = " / ".join(" ".join(MORSE[c] for c in w) for w in ("HELLO", "WORLD"))
        self.assertEqual(decode.from_morse(text.encode()), b"HELLO WORLD")


class Flags(unittest.TestCase):
    def test_custom_format(self):
        for spec in ("USF", "USF{}", "USF{.*}", r"USF\{[a-z]+\}"):
            with self.subTest(spec):
                data = base64.b64encode(b"flag{decoy} USF{real} x{y}")
                self.assertEqual(likely(data, spec), ["USF{real}"])

    def test_unfamiliar_format_is_only_possible(self):
        report = solve(b"the answer is bugs{found_one}")
        self.assertEqual(report.likely(), [])
        self.assertEqual([f.text for f in report.possible()], ["bugs{found_one}"])

    def test_no_false_flags(self):
        for name, data in {"prose": b"Nothing to see here, move along please. " * 20,
                           "code": b"int main() { return 0; }\nstruct a { int b; };\n" * 20,
                           "noise": NOISE, "empty": b""}.items():
            with self.subTest(name):
                self.assertEqual(solve(data).flags, [])


class DecodedText(unittest.TestCase):
    def test_hint_without_a_flag_is_shown(self):
        data = NOISE + b"\0" + base64.b64encode(b"p4ssw0rd: hunter2") + b"\0" + NOISE
        self.assertEqual([d.data for d in solve(data).decoded], [b"p4ssw0rd: hunter2"])

    def test_ordinary_symbol_names_are_not(self):
        names = b"\0".join([b"rl_unix_word_rubout", b"GLIBC_2_34_PRIVATE", b"rot_backward_char",
                            b"ree_unixbunqhar", b"_ITM_deregisterTMCloneTable", b"7" * 28])
        self.assertEqual(solve(NOISE + names + NOISE).decoded, [])


class Identify(unittest.TestCase):
    def test_types_version_1_got_wrong(self):
        for data, category in ((gzip.compress(b"x"), "compressed"), (bz2.compress(b"x"), "compressed"),
                               (b"PK\x03\x04" + b"\0" * 40, "archive"), (b"hello there", "text"),
                               (b"#!/bin/bash\necho hi\n", "text"), (b"BM is a word", "text"),
                               (b"RIFF\0\0\0\0WAVEfmt ", "media"), (png(b"x"), "image")):
            with self.subTest(category):
                self.assertEqual(identify(data).category, category)

    def test_every_category_has_a_cheatsheet(self):
        from yam_ctf.identify import _SIGNATURES
        for _, _, kind in _SIGNATURES:
            self.assertIn(kind.category, cheats.SHEETS)


class LimitsHold(unittest.TestCase):
    def test_decompression_bomb(self):
        bomb = gzip.compress(b"\0" * 20_000_000)
        self.assertEqual(len(decode.decompress(bomb, 1000).data), 1000)
        report = solve(bomb, total_bytes=1_000_000)
        self.assertLessEqual(sum(len(i.data) for i in report.examined), 1_000_000 + len(bomb))
        self.assertTrue(report.notes)

    def test_damaged_gzip_keeps_what_it_can(self):
        data = gzip.compress(FLAG + os.urandom(5000))[:-2000]
        report = solve(data)
        self.assertEqual([f.text for f in report.likely()], [FLAG.decode()])
        self.assertIn("partly", report.notes[0])

    def test_time_limit(self):
        data = b"\n".join(base64.b64encode(os.urandom(30)) for _ in range(20000))
        start = time.monotonic()
        report = solve(data, seconds=0.05)
        self.assertLess(time.monotonic() - start, 5)
        self.assertIn("time limit", " ".join(report.notes))


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def path(self, name, data=None):
        path = os.path.join(self.dir.name, name)
        if data is not None:
            Path(path).write_bytes(data)
        return path

    def test_solve(self):
        code, out, _ = run(self.path("a.txt", base64.b64encode(base64.b64encode(FLAG))))
        self.assertEqual(code, 0)
        self.assertIn(FLAG.decode(), out)
        self.assertIn("Base64 x2", out)

    def test_stuck_shows_next_steps(self):
        _, out, _ = run(self.path("my file.txt", b"nothing here"))
        self.assertIn("No flag found", out)
        self.assertIn("my file.txt'", out)

    def test_decode_shows_only_sensible_results(self):
        for text, expected in (("aGVsbG8gd29ybGQ=", "hello world"),
                               ("uryyb jbeyq guvf vf n grfg", "hello world this is a test")):
            with self.subTest(expected):
                _, out, _ = run("decode", text)
                self.assertIn(expected, out)
                self.assertEqual(out.count("=="), 2)

    def test_decode_admits_defeat(self):
        _, out, _ = run("decode", "nTIfoT8tT10jB293ozIxOlO0nTym")
        self.assertIn("Nothing decoded", out)

    def test_decode_saves_without_overwriting(self):
        target = self.path("out")
        text = base64.b64encode(png(b"x")).decode()
        self.assertEqual(run("decode", text, "-o", target)[0], 0)
        self.assertEqual(Path(target).read_bytes(), png(b"x"))
        self.assertEqual(run("decode", text, "-o", target)[0], 2)

    def test_errors_are_clear(self):
        for argv in ((self.path("missing"),), (self.dir.name,), ("decode", ""),
                     ("decode", "x", "--flag", "(")):
            with self.subTest(argv):
                code, _, err = run(*argv)
                self.assertEqual(code, 2)
                self.assertTrue(err.startswith("yam: "))

    def test_escape_codes_never_reach_the_terminal(self):
        _, out, _ = run("decode", base64.b64encode(b"hello \x1b]0;owned this is the end").decode())
        self.assertIn("owned", out)
        self.assertNotIn("\x1b", out)

    def test_other_commands(self):
        for argv in (("doctor",), ("cheat",), ("cheat", "pcap"), ("--version",), ("--help",)):
            with self.subTest(argv):
                self.assertEqual(run(*argv)[0], 0)

    def test_launcher_ignores_modules_in_the_current_folder(self):
        self.path("base64.py", b"raise SystemExit('ran a challenge file')")
        done = subprocess.run([sys.executable, "-I", str(ROOT / "bin" / "yam"), "decode",
                               base64.b64encode(FLAG).decode()],
                              cwd=self.dir.name, capture_output=True, text=True)
        self.assertIn(FLAG.decode(), done.stdout)


if __name__ == "__main__":
    unittest.main()
