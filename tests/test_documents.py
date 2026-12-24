import base64
import io
import random
import shutil
import struct
import unittest
import zipfile
import zlib

from helpers import FLAG, likely, png, solve
from yam_ctf import documents


def pdf(*streams, extra=b""):
    out = b"%PDF-1.4\n" + extra
    for number, (header, body) in enumerate(streams, 1):
        out += b"%d 0 obj\n<< /Length %d %s >>\nstream\n%s\nendstream\nendobj\n" % (
            number, len(body), header, body)
    return out + b"trailer << >>\n%%EOF"


def docx(xml, **files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", xml)
        for name, data in files.items():
            archive.writestr("word/" + name.replace("_", "."), data)
    return out.getvalue()


def vba(source):
    """Compress as VBA does, using one back-reference to exercise that path."""
    body = b"".join(b"\x00" + source[i:i + 8] for i in range(0, len(source), 8))
    return b"compiled junk" + b"\x01" + struct.pack("<H", 0xB000 | len(body) - 1) + body


def ole(streams):
    """A minimal compound file. Every stream is padded past the small-stream limit."""
    names = [("Root Entry", 5, 0xFFFFFFFE, 0)]
    fat, sectors = [0xFFFFFFFD], []
    for name, data in streams.items():
        size = max(4096, len(data))
        data = data.ljust((size + 511) // 512 * 512, b"\0")
        names.append((name, 2, len(fat), size))
        count = len(data) // 512
        fat += [len(fat) + i + 1 for i in range(count - 1)] + [0xFFFFFFFE]
        sectors.append(data)
    start = len(fat)
    directory = b"".join(
        name.encode("utf-16-le").ljust(64, b"\0")
        + struct.pack("<HBBIII", len(name) * 2 + 2, kind, 1, *[0xFFFFFFFF] * 3) + bytes(36)
        + struct.pack("<III", first, size, 0) for name, kind, first, size in names)
    directory = directory.ljust((len(directory) + 511) // 512 * 512, b"\0")
    count = len(directory) // 512
    fat += [len(fat) + i + 1 for i in range(count - 1)] + [0xFFFFFFFE]
    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16)
              + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
              + struct.pack("<IIIIIIIII", 0, 1, start, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
              + struct.pack("<109I", 0, *[0xFFFFFFFF] * 108))
    fat += [0xFFFFFFFF] * (128 - len(fat))
    return header + struct.pack("<128I", *fat) + b"".join(sectors) + directory


class Pdf(unittest.TestCase):
    def test_challenges(self):
        half = len(FLAG) // 2
        pieces = b"BT [(%s) -20 (%s)] TJ ET" % (FLAG[:half], FLAG[half:])
        letters = b"BT " + b" ".join(b"(%c) Tj 5 0 Td" % c for c in FLAG) + b" ET"
        for name, data in {
            "comment": pdf(extra=b"% " + base64.b64encode(FLAG) + b"\n"),
            "compressed text": pdf((b"/Filter /FlateDecode", zlib.compress(pieces))),
            "a letter at a time": pdf((b"/Filter /FlateDecode", zlib.compress(letters))),
            "hex string": pdf((b"", b"BT <" + FLAG.hex().encode() + b"> Tj ET")),
            "octal escapes": pdf((b"", b"BT (" + b"".join(b"\\%03o" % c for c in FLAG) + b") Tj ET")),
            "two filters": pdf((b"/Filter [/ASCIIHexDecode /FlateDecode]",
                                zlib.compress(pieces).hex().encode() + b">")),
            "attached image": pdf((b"/Filter /FlateDecode",
                                   zlib.compress(png(bytes(12), 2, 2) + FLAG[::-1]))),
            "javascript": pdf(extra=b"<< /JS (var a = '" + base64.b64encode(FLAG) + b"';) >>\n"),
        }.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])

    @unittest.skipUnless(shutil.which("pdftotext"), "needs pdftotext")
    def test_pdftotext_does_not_break_on_a_bad_file(self):
        solve(pdf((b"", b"junk")))

    def test_encrypted_is_explained(self):
        self.assertIn("encrypted", " ".join(solve(pdf(extra=b"/Encrypt 5 0 R\n")).notes))


class Office(unittest.TestCase):
    def test_docx(self):
        pieces = "".join(f"<w:r><w:t>{chr(c)}</w:t></w:r>" for c in FLAG)
        self.assertEqual(likely(docx(f"<w:p>{pieces}</w:p>")), [FLAG.decode()])
        self.assertEqual(likely(docx("<w:p/>", image_png=png(bytes(12), 2, 2) + FLAG)),
                         [FLAG.decode()])

    MACRO = b'Attribute VB_Name = "Module1"\r\nSub AutoOpen()\r\n%s\r\nEnd Sub\r\n'

    def test_macros(self):
        joined = b'x = "pico" & Chr(67) & "TF{" & _\r\n "pr4ctice_m4kes" & "_perfect}"'
        for name, line in (("plain", b"' " + FLAG), ("base64", b'x = "' + base64.b64encode(FLAG) + b'"'),
                           ("joined", joined)):
            with self.subTest(name):
                data = ole({"Module1": vba(self.MACRO % line)})
                report = solve(data)
                self.assertEqual([f.text for f in report.likely()], [FLAG.decode()])
                self.assertIn("macro: Module1", " ".join(report.notes))
                self.assertEqual(likely(docx("<w:p/>", vbaProject_bin=data)), [FLAG.decode()])

    def test_back_references(self):
        # "abc" then a copy of 9 bytes from 3 back
        body = b"\x08" + b"abc" + struct.pack("<H", 2 << 12 | 6)
        packed = b"\x01" + struct.pack("<H", 0xB000 | len(body) - 1) + body
        prefix = b"\x00Attribut"
        self.assertEqual(documents.vba_source(b"\x01" + struct.pack("<H", 0xB000 | 8) + prefix),
                         b"Attribut")
        body = prefix + b"\x08abc" + struct.pack("<H", 2 << 12 | 6)
        packed = b"\x01" + struct.pack("<H", 0xB000 | len(body) - 1) + body
        self.assertEqual(documents.vba_source(packed), b"Attribut" + b"abc" * 4)

    def test_damaged(self):
        good, generator = ole({"Module1": vba(self.MACRO % b"x")}), random.Random(2)
        for _ in range(40):
            data = bytearray(good)
            for _ in range(8):
                data[generator.randrange(24, 1200)] = generator.randrange(256)
            try:
                documents.ole_streams(bytes(data[:generator.randrange(80, len(data))]))
            except (struct.error, IndexError, ValueError):
                pass  # the caller reports these
        solve(good[:700])


if __name__ == "__main__":
    unittest.main()
