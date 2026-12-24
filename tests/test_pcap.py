import base64
import gzip
import random
import struct
import unittest
import zlib

from helpers import FLAG, likely, solve
from yam_ctf import pcap


def ip(number, body, source=1, target=2):
    return (struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, number, 0)
            + bytes([10, 0, 0, source, 10, 0, 0, target]) + body)


def tcp(payload, sequence, sport=40000, dport=80, flags=0x18, **route):
    return ip(6, struct.pack(">HHIIBBHHH", sport, dport, sequence & 0xFFFFFFFF, 0, 0x50, flags,
                             0, 0, 0) + payload, **route)


def udp(payload, sport=5000, dport=9999):
    return ip(17, struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload)


def ping(payload):
    return ip(1, struct.pack(">BBHHH", 8, 0, 0, 1, 1) + payload)


def dns(name, number):
    labels = b"".join(bytes([len(x)]) + x for x in name.split(b"."))
    return udp(struct.pack(">HHHHHH", number, 0x100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1", dport=53)


def capture(packets, order="<", link=1):
    frame = (lambda p: bytes(12) + b"\x08\x00" + p) if link == 1 else (lambda p: p)
    out = struct.pack(order + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for packet in map(frame, packets):
        out += struct.pack(order + "IIII", 0, 0, len(packet), len(packet)) + packet
    return out


def capture_ng(packets):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 101, 0, 0))
    for packet in packets:
        out += block(6, struct.pack("<IIIII", 0, 0, 0, len(packet), len(packet)) + packet)
    return out


def split(data, size, start=1000, **options):
    return [tcp(data[i:i + size], start + i, **options) for i in range(0, len(data), size)]


HIDDEN = base64.b64encode(FLAG)


class Captures(unittest.TestCase):
    def test_challenges(self):
        page = gzip.compress(b"<html>" + b"filler " * 50 + FLAG)
        response = (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n"
                    % len(page) + page)
        chunked = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   + b"".join(b"%x\r\n%s\r\n" % (len(page[i:i + 9]), page[i:i + 9])
                              for i in range(0, len(page), 9)) + b"0\r\n\r\n")
        deflated = zlib.compress(FLAG)
        shuffled = split(FLAG, 4)
        random.Random(3).shuffle(shuffled)
        wrapped = split(FLAG, 4, start=2**32 - 9)
        for name, packets in {
            "split over packets": split(b"data: " + FLAG, 3),
            "out of order": shuffled,
            "sequence numbers wrap": wrapped,
            "sent twice": [p for p in split(FLAG, 5) for _ in range(2)],
            "http, gzip": split(response, 50),
            "http, chunked": split(chunked, 40),
            "http, deflate": split(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n"
                                   b"Content-Length: %d\r\n\r\n%s" % (len(deflated), deflated), 20),
            "email attachment": split(base64.encodebytes(gzip.compress(b"x" * 9 + FLAG * 3)), 30),
            "udp, one byte each": [udp(bytes([c])) for c in FLAG],
            "ping, one byte each": [ping(bytes([c]) + b"abcdefgh") for c in FLAG],
            "ping, base64": [ping(HIDDEN[i:i + 8]) for i in range(0, len(HIDDEN), 8)],
            "dns, hex": [dns(FLAG.hex().encode()[i:i + 10] + b".evil.com", i)
                         for i in range(0, 2 * len(FLAG), 10)],
            "dns, base32": [dns(base64.b32encode(FLAG).rstrip(b"=")[i:i + 9] + b".x.evil.com", i)
                            for i in range(0, 52, 9)],
        }.items():
            for kind, data in (("pcap", capture(packets)), ("big-endian", capture(packets, ">", 101)),
                               ("pcapng", capture_ng(packets))):
                with self.subTest(name, kind=kind):
                    self.assertEqual(likely(data), [FLAG.decode()])

    def test_port_reuse(self):
        packets = [tcp(b"", 5, flags=2), tcp(b"first one", 6), tcp(b"", 900, flags=2),
                   tcp(FLAG, 901)]
        self.assertEqual(likely(capture(packets)), [FLAG.decode()])

    def test_logins(self):
        basic = base64.b64encode(b"admin:hunter2")
        for stream, expected in (
                (b"USER bob\r\nPASS s3cret\r\n", "bob / s3cret"),
                (b"GET / HTTP/1.1\r\nAuthorization: Basic " + basic + b"\r\n\r\n", "admin / hunter2"),
                (b"POST /login HTTP/1.1\r\nContent-Length: 26\r\n\r\nusername=eve&password=a%21b",
                 "eve / a!b"),
                (b"a1 LOGIN \"al\" \"pw123\"\r\n", "al / pw123")):
            with self.subTest(expected):
                self.assertIn(expected, " ".join(solve(capture(split(stream, 7))).notes))

    def test_summary(self):
        report = solve(capture([udp(b"x"), tcp(b"y", 1)]))
        self.assertIn("2 packets", report.summary[0])

    def test_damaged(self):
        for good in (capture(split(FLAG, 4)), capture_ng(split(FLAG, 4))):
            generator = random.Random(5)
            for _ in range(60):
                data = bytearray(good)
                for _ in range(6):
                    data[generator.randrange(4, len(data))] = generator.randrange(256)
                for link, frame in pcap.frames(bytes(data[:generator.randrange(4, len(data))])):
                    pcap.parse(link, frame)
        solve(good[:40])


if __name__ == "__main__":
    unittest.main()
