import base64
import unittest

from helpers import FLAG, likely, png, run, solve
from yam_ctf import ciphers
from yam_ctf.flags import FlagFinder

PROSE = (b"The old lighthouse keeper climbed the stairs every night to light the lamp. He had done "
         b"so for thirty years, and in all that time he had never once seen another person on the "
         b"rocks below. That is why the footprints in the wet sand worried him so much this morning.")


def encrypt(data, key):
    return ciphers.vigenere(data, bytes((26 - (k - 97)) % 26 + 97 for k in key.lower()))


class Letters(unittest.TestCase):
    def test_flags(self):
        for name, data in {
            "caesar": ciphers.affine(FLAG, 1, 7),
            "atbash": ciphers.affine(FLAG, 25, 25),
            "affine": ciphers.affine(FLAG, 5, 8),
            "vigenere, common key": encrypt(FLAG, b"dragon"),
            "vigenere, short key": encrypt(FLAG, b"xqz"),
            "vigenere, key in the text": b"key: ZEPHYRUS\n" + encrypt(FLAG, b"zephyrus"),
            "caesar in base64": base64.b64encode(ciphers.affine(b"the flag is " + FLAG, 1, 4)),
        }.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])

    def test_prose(self):
        for name, data in {"caesar": ciphers.affine(PROSE, 1, 3),
                           "affine": ciphers.affine(PROSE, 7, 2),
                           "vigenere": encrypt(PROSE, b"quartz"),
                           "vigenere, repeated letters": encrypt(PROSE, b"banana")}.items():
            with self.subTest(name):
                found = ciphers.solve(data, FlagFinder()).decoded
                self.assertEqual([d.data for d in found], [PROSE])

    def test_vigenere_key_is_reported(self):
        found = ciphers.solve(encrypt(PROSE, b"quartz"), FlagFinder()).decoded
        self.assertEqual(found[0].steps, ("Vigenere, key QUARTZ",))

    def test_custom_flag_format(self):
        self.assertEqual(likely(encrypt(b"cyberherd{hello}", b"bull"), "cyberherd"),
                         ["cyberherd{hello}"])


class Xor(unittest.TestCase):
    def test_flags(self):
        for name, data in {
            "one byte, hex": ciphers.xor(FLAG, b"\x5a").hex().encode(),
            "one byte, base64": base64.b64encode(ciphers.xor(FLAG, b"\xa7")),
            "one byte, raw": ciphers.xor(FLAG, b"\xa7"),
            "labelled": b"c = " + ciphers.xor(FLAG, b"\x13").hex().encode(),
            "repeating key": ciphers.xor(FLAG, b"k3y!").hex().encode(),
            "key as long as the prefix": ciphers.xor(FLAG, b"8bytekey").hex().encode(),
            "common key": ciphers.xor(b"well done: " + FLAG, b"secret").hex().encode(),
            "long text": ciphers.xor(PROSE * 3 + FLAG, b"Zq9-longer-key").hex().encode(),
        }.items():
            with self.subTest(name):
                self.assertEqual(likely(data), [FLAG.decode()])

    def test_flag_inside_other_data(self):
        data = ciphers.xor(bytes(range(256)) + FLAG + bytes(range(256)), b"\x5a")
        self.assertEqual(likely(data), [FLAG.decode()])

    def test_encrypted_image(self):
        image = png(bytes(12), 2, 2) + base64.b64encode(FLAG)
        for key in (b"\x42", b"s3cr3tkey"):
            with self.subTest(key):
                self.assertEqual(likely(ciphers.xor(image, key)), [FLAG.decode()])


class Quiet(unittest.TestCase):
    def test_nothing_invented(self):
        code = b"static int ab(int c) { return c; }\nenum xyz{one_two};\nmap abc{value}\n" * 5
        for name, data in {"prose": PROSE, "code": code, "hash": b"5f4dcc3b5aa765d61d8327deb882cf99",
                           "short": b"hi"}.items():
            with self.subTest(name):
                report = solve(data)
                self.assertEqual((report.likely(), report.decoded), ([], []))


class CommandLine(unittest.TestCase):
    def test_search(self):
        _, out, _ = run("crypto", encrypt(FLAG, b"dragon").decode())
        self.assertIn(FLAG.decode(), out)
        self.assertIn("key DRAGON", out)

    def test_with_key(self):
        for text, key, expected in (("LXFOPVEFRNHR", "lemon", "ATTACKATDAWN"),
                                    ("Khoor", "3", "Hello"),
                                    (ciphers.xor(FLAG, b"\x01\xff").hex(), "0x01ff", FLAG.decode())):
            with self.subTest(key):
                self.assertIn(expected, run("crypto", text, "-k", key)[1])

    def test_failure_is_explained(self):
        self.assertIn("No luck", run("crypto", "QZX")[1])


if __name__ == "__main__":
    unittest.main()
