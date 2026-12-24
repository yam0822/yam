import base64
import random
import time
import unittest

from helpers import FLAG, likely, run, solve
from test_archives import make_zip
from yam_ctf import rsa

RANDOM = random.Random(6)
M = int.from_bytes(FLAG, "big")
SHORT = int.from_bytes(b"flag{ok}", "big")


def prime(bits, e=65537):
    while True:
        p = RANDOM.getrandbits(bits) | 3 << bits - 2 | 1
        if rsa.is_prime(p) and (p - 1) % e:
            return p


def after(n, e=65537):
    n += 2
    while not (rsa.is_prime(n) and (n - 1) % e):
        n += 2
    return n


def der(tag, body):
    size = len(body)
    head = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
    return bytes([tag]) + head + body


def integer(n):
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def show(**values):
    return "\n".join(f"{name} = {value}" for name, value in values.items()).encode()


class Attacks(unittest.TestCase):
    def test_challenges(self):
        e = 65537
        p, q, r = prime(512), prime(512), prime(512)
        n = p * q
        d = pow(e, -1, (p - 1) * (q - 1))
        c = pow(M, e, n)
        near = after(p)
        smooth = 2
        while smooth.bit_length() < 500 or not rsa.is_prime(smooth + 1):
            smooth = 2 if smooth.bit_length() > 520 else smooth * RANDOM.randrange(2, 3000)
        smooth += 1
        small_d = prime(200)
        big_e = pow(small_d, -1, (p - 1) * (q - 1))
        threes = [prime(512, 3) * prime(512, 3) for _ in range(3)]
        long = int.from_bytes(FLAG * 3, "big")
        for name, text in {
            "p and q": show(p=p, q=q, e=e, c=c),
            "p only": show(n=n, p=p, e=e, c=c),
            "private key": show(N=n, d=d, ciphertext=hex(c)),
            "phi": show(n=n, e=e, phi=(p - 1) * (q - 1), c=c),
            "leaked dp": show(n=n, e=e, dp=d % (p - 1), c=c),
            "small exponent": show(n=n, e=3, c=pow(M, 3)),
            "small exponent, wrapped": show(n=1 << 740 | 1, e=3, c=pow(M, 3) % (1 << 740 | 1)),
            "three recipients": show(e=3, **{f"n{i}": x for i, x in enumerate(threes)},
                                     **{f"c{i}": pow(long, 3, x) for i, x in enumerate(threes)}),
            "same modulus": show(n=n, e1=e, e2=257, c1=c, c2=pow(M, 257, n)),
            "shared prime": show(n1=n, n2=p * r, e=e, c=c),
            "close primes": show(n=p * near, e=e, c=pow(M, e, p * near)),
            "square": show(n=p * p, e=e, c=pow(M, e, p * p)),
            "prime modulus": show(n=p, e=e, c=pow(M, e, p)),
            "small private exponent": show(n=n, e=big_e, c=pow(M, big_e, n)),
            "smooth prime": show(n=q * smooth, e=e, c=pow(M, e, q * smooth)),
            "small factor": show(n=q * 7919, e=e, c=pow(M, e, q * 7919)),
            "padded": show(n=n, e=e, d=d, c=pow(int.from_bytes(
                b"\x02" + b"\x77" * (127 - 2 - len(FLAG)) + b"\0" + FLAG, "big"), e, n)),
        }.items():
            with self.subTest(name):
                self.assertEqual(likely(text), [FLAG.decode()])

    def test_small_modulus(self):
        p, q = prime(40), prime(41)
        self.assertEqual(likely(show(n=p * q, e=65537, c=pow(SHORT, 65537, p * q))), ["flag{ok}"])

    def test_key_file_and_binary_message(self):
        p = prime(512)
        q = after(p)
        n, c = p * q, pow(M, 65537, p * q)
        key = der(0x30, der(0x30, der(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01") + b"\x05\0")
                  + der(3, b"\0" + der(0x30, integer(n) + integer(65537))))
        pem = (b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(key)
               + b"-----END PUBLIC KEY-----\n")
        data = make_zip({"key.pem": pem, "flag.enc": c.to_bytes(128, "big")})
        self.assertEqual(likely(data), [FLAG.decode()])

    def test_private_key_file(self):
        p, q = prime(512), prime(512)
        d = pow(65537, -1, (p - 1) * (q - 1))
        key = der(0x30, b"".join(integer(x) for x in (
            0, p * q, 65537, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))
        pem = (b"-----BEGIN RSA PRIVATE KEY-----\n" + base64.encodebytes(key)
               + b"-----END RSA PRIVATE KEY-----\n")
        text = pem + show(c=pow(M, 65537, p * q))
        self.assertEqual(likely(text), [FLAG.decode()])

    def test_strong_key_gives_up_in_time(self):
        n, start = prime(1024) * prime(1024), time.monotonic()
        report = solve(show(n=n, e=65537, c=RANDOM.getrandbits(2000)))
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual(report.flags, [])
        self.assertIn("factordb", " ".join(report.notes))

    def test_odd_input(self):
        for text in (b"n = 0\nc = 5", b"n = 1\ne = 0\nc = 5", b"n = 35\ne = 1\nc = 5", b"n = 9\nc = 0",
                     b"n = 15\ne = 5\nc = 40", b"n = 100\nd = 0\nc = 10", b"n = " + b"9" * 6000 + b"\nc = 1",
                     b"p = 0\nq = 7\nc = 2", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"):
            with self.subTest(text[:20]):
                self.assertEqual(solve(text, seconds=5).likely(), [])

    def test_command(self):
        out = run("crypto", show(n=2**740 + 1, e=3, c=pow(M, 3) % (2**740 + 1)).decode())[1]
        self.assertIn(FLAG.decode(), out)


if __name__ == "__main__":
    unittest.main()
