import base64
import gzip
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from helpers import FLAG, likely, png, run, solve, zip_one

HAS_7Z = shutil.which("7z")


def make_zip(files, comment=b""):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.comment = comment
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


def make_tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    return out.getvalue()


def with_7z(files, name, *options):
    with tempfile.TemporaryDirectory() as folder:
        for file, data in files.items():
            Path(folder, file).write_bytes(data)
        subprocess.run(["7z", "a", *options, name, *files], cwd=folder, check=True,
                       stdout=subprocess.DEVNULL)
        return Path(folder, name).read_bytes()


class Unpacking(unittest.TestCase):
    def test_challenges(self):
        nested = FLAG
        for n in range(25):
            nested = make_zip({f"{n}.zip": nested}) if n % 2 else make_tar({f"{n}.tar": nested})
        for name, data in {
            "zip": make_zip({"a.txt": b"no", "b/flag.txt": FLAG}),
            "tar.gz": gzip.compress(make_tar({"flag.txt": FLAG})),
            "encoded in a zip": make_zip({"a.txt": base64.b64encode(FLAG)}),
            "25 nested archives": nested,
            "zip comment": make_zip({"a": b"x"}, comment=FLAG),
            "file name": make_zip({FLAG.decode(): b"x"}),
            "fake encryption": zip_one("a.txt", FLAG, fake_lock=True),
            "zip after an image": png(bytes(12), 2, 2) + make_zip({"flag.txt": FLAG}),
        }.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])

    @unittest.skipUnless(HAS_7Z, "needs 7z")
    def test_7z(self):
        self.assertEqual(likely(with_7z({"flag.txt": FLAG}, "a.7z")), [FLAG.decode()])


class Cracking(unittest.TestCase):
    def check(self, data, password, **options):
        report = solve(data, **options)
        self.assertEqual([f.text for f in report.likely()], [FLAG.decode()])
        self.assertIn(password, " ".join(report.notes))

    def test_common_password(self):
        self.check(zip_one("flag.txt", FLAG, b"letmein"), "letmein")

    def test_password_left_in_the_challenge(self):
        inner = zip_one("flag.txt", FLAG, b"Tr0ub4dor&3")
        self.check(make_zip({"note.txt": b"The password is: Tr0ub4dor&3.", "x.zip": inner}),
                   "Tr0ub4dor&3")

    def test_encoded_password(self):
        inner = zip_one("flag.txt", FLAG, b"sup3r_s3cret_pw")
        self.check(make_zip({"note.txt": base64.b64encode(b"sup3r_s3cret_pw"), "x.zip": inner}),
                   "sup3r_s3cret_pw")

    def test_wordlist(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "words")
            Path(path).write_bytes(b"\n".join(b"w%d" % n for n in range(30000)) + b"\nzebra99\n")
            self.check(zip_one("flag.txt", FLAG, b"zebra99"), "zebra99", wordlist=path)

    @unittest.skipUnless(HAS_7Z, "needs 7z")
    def test_archives_made_by_7z(self):
        for name, options in (("aes.zip", ["-mem=AES256"]), ("old.zip", ["-mem=ZipCrypto"]),
                              ("a.7z", []), ("hidden.7z", ["-mhe=on"])):
            with self.subTest(name):
                self.check(with_7z({"flag.txt": FLAG, "big": b"hello " * 5000}, name,
                                   "-pdragon", *options), "dragon")

    def test_uncrackable(self):
        report = solve(zip_one("flag.txt", FLAG, b"\x01not in any list"))
        self.assertEqual(report.flags, [])
        self.assertIn("locked", " ".join(report.notes))

    def test_all_looks_past_a_decoy(self):
        data = make_zip({"a.txt": b"flag{decoy}", "x.zip": zip_one("f", FLAG, b"dragon")})
        self.assertEqual(likely(data), ["flag{decoy}"])
        self.assertIn(FLAG.decode(), likely(data, keep_going=True))


class Safety(unittest.TestCase):
    def test_saved_names_stay_in_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = os.path.join(folder, "c.zip"), os.path.join(folder, "out")
            Path(source).write_bytes(make_zip({"../../evil.sh": b"one", "..\\win.txt": b"two",
                                               "/abs/.bashrc": b"three", "a\x1b[31mb": b"four"}))
            code, out, _ = run(source, "-o", target)
            self.assertEqual(code, 0)
            self.assertNotIn("\x1b", out)
            self.assertEqual(sorted(os.listdir(folder)), ["c.zip", "out"])
            self.assertEqual(sorted(os.listdir(target)),
                             ["001-evil.sh", "002-win.txt", "003-bashrc", "004-a__31mb"])
            self.assertEqual(run(source, "-o", target)[0], 2)  # never overwrites

    def test_zip_bomb(self):
        report = solve(make_zip({"a": bytes(30_000_000), "b": b"ok"}), total_bytes=1_000_000)
        self.assertLess(sum(len(i.data) for i in report.examined), 2_000_000)
        self.assertIn("size limit", " ".join(report.notes))

    def test_damaged_archives(self):
        good = make_zip({"a.txt": b"hello " * 100})
        for data in (good[:60], good[:-30], good[:40] + b"\xff" * 20 + good[60:],
                     make_tar({"a": b"x" * 2000})[:900], b"7z\xbc\xaf\x27\x1c" + bytes(40),
                     b"Rar!\x1a\x07" + bytes(40), zip_one("a", b"abc", b"\xfe")[:50]):
            with self.subTest(data[:4]):
                solve(data)  # must not raise

    def test_time_limit_while_cracking(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "words")
            Path(path).write_bytes(b"\n".join(b"word%d" % n for n in range(400_000)))
            start = time.monotonic()
            report = solve(zip_one("a", FLAG, b"\xfe"), wordlist=path, seconds=1)
        self.assertLess(time.monotonic() - start, 4)
        self.assertIn("time limit", " ".join(report.notes))


if __name__ == "__main__":
    unittest.main()
