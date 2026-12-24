"""Read network captures: conversations, logins, transferred files, and smuggled data."""

from __future__ import annotations

import base64
import re
import struct
import urllib.parse
import zlib
from collections import Counter, defaultdict
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

from .engine import Engine, Item, check, try_decode

MAX_STREAMS = 400
MAX_STREAM = 20_000_000


class Packet(NamedTuple):
    protocol: str  # TCP, UDP or ICMP
    source: str
    target: str
    sport: int
    dport: int
    sequence: int
    flags: int
    payload: bytes


# ---- Capture files ----

def frames(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield (link type, frame) from a pcap or pcapng file, ignoring a damaged tail."""
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng_frames(data)
        return
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    if len(data) < 24:
        return
    link = struct.unpack(order + "I", data[20:24])[0] & 0xFFFF
    position = 24
    while position + 16 <= len(data):
        size = struct.unpack(order + "I", data[position + 8:position + 12])[0]
        yield link, data[position + 16:position + 16 + size]
        position += 16 + size


def _pcapng_frames(data: bytes) -> Iterator[Tuple[int, bytes]]:
    order, links, position = "<", [], 0
    while position + 12 <= len(data):
        if data[position:position + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[position + 8:position + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        kind, size = struct.unpack(order + "II", data[position:position + 8])
        if size < 12:
            return
        block = data[position + 8:position + size - 4]
        if kind == 1 and len(block) >= 2:
            links.append(struct.unpack(order + "H", block[:2])[0])
        elif kind == 6 and len(block) >= 20:
            interface, _, _, length = struct.unpack(order + "IIII", block[:16])
            if interface < len(links):
                yield links[interface], block[20:20 + length]
        elif kind == 3 and links:
            yield links[0], block[4:]
        position += size


def parse(link: int, frame: bytes) -> Optional[Packet]:
    """Decode one frame down to its TCP, UDP or ICMP payload."""
    try:
        if link == 1:
            position = 12
            while frame[position:position + 2] in (b"\x81\x00", b"\x88\xa8"):  # VLAN tags
                position += 4
            if frame[position:position + 2] not in (b"\x08\x00", b"\x86\xdd"):
                return None
            packet = frame[position + 2:]
        elif link in (0, 108):
            packet = frame[4:]
        elif link in (12, 14, 101, 228, 229):
            packet = frame
        elif link == 113:
            packet = frame[16:]
        elif link == 276:
            packet = frame[20:]
        else:
            return None
        if packet[0] >> 4 == 4:
            header = (packet[0] & 15) * 4
            total = struct.unpack(">H", packet[2:4])[0] or len(packet)
            if struct.unpack(">H", packet[6:8])[0] & 0x1FFF:
                return None  # a later fragment
            number = packet[9]
            source, target = (".".join(map(str, packet[a:a + 4])) for a in (12, 16))
            body = packet[header:total]
        elif packet[0] >> 4 == 6:
            number = packet[6]
            source, target = (f"[{packet[a:a + 16].hex(':', 2)}]" for a in (8, 24))
            body = packet[40:40 + struct.unpack(">H", packet[4:6])[0]]
        else:
            return None
        if number == 6:
            sport, dport, sequence = struct.unpack(">HHI", body[:8])
            return Packet("TCP", source, target, sport, dport, sequence, body[13],
                          body[(body[12] >> 4) * 4:])
        if number == 17:
            sport, dport = struct.unpack(">HH", body[:4])
            return Packet("UDP", source, target, sport, dport, 0, 0, body[8:])
        if number in (1, 58):
            return Packet("ICMP", source, target, 0, 0, 0, body[0], body[8:])
    except (IndexError, struct.error):
        pass
    return None


# ---- Conversations ----

def reassemble(segments: List[Tuple[int, bytes]]) -> bytes:
    """Put TCP segments in order, dropping what was sent twice."""
    if not segments:
        return b""
    base = segments[0][0]

    def offset(sequence: int) -> int:  # sequence numbers wrap around at 2**32
        return (sequence - base + 0x80000000 & 0xFFFFFFFF) - 0x80000000

    out, position = bytearray(), None
    for sequence, payload in sorted(segments, key=lambda s: (offset(s[0]), -len(s[1]))):
        start = offset(sequence)
        if position is None:
            position = start
        if start + len(payload) <= position:
            continue
        out += payload[max(0, position - start):]
        position = start + len(payload)
        if len(out) > MAX_STREAM:
            break
    return bytes(out)


_HTTP = re.compile(rb"(?:HTTP/1\.[01] \d{3}|(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) \S+ HTTP/1)")


def http_messages(stream: bytes) -> Iterator[Tuple[bytes, bytes]]:
    """Yield (headers, body) for each HTTP message in one direction of a stream."""
    position = 0
    while _HTTP.match(stream, position):
        end = stream.find(b"\r\n\r\n", position)
        if end < 0:
            yield stream[position:], b""
            return
        head, start = stream[position:end], end + 4
        fields = {k.strip().lower(): v.strip() for k, _, v in
                  (line.partition(b":") for line in head.split(b"\r\n")[1:])}
        length = fields.get(b"content-length", b"")
        if b"chunked" in fields.get(b"transfer-encoding", b"").lower():
            body, position = _unchunk(stream, start)
        elif length.isdigit() and not _HTTP.match(stream, start):
            position = start + int(length)
            body = stream[start:position]
        else:
            following = _HTTP.search(stream, start)
            position = following.start() if following else len(stream)
            body = stream[start:position]
        if fields.get(b"content-encoding", b"").lower() == b"deflate":
            for bits in (15, -15):
                try:
                    body = zlib.decompressobj(bits).decompress(body, MAX_STREAM)
                    break
                except zlib.error:
                    pass
        yield head, body


def _unchunk(stream: bytes, position: int) -> Tuple[bytes, int]:
    out = bytearray()
    while True:
        end = stream.find(b"\r\n", position)
        size = re.match(rb"[0-9a-fA-F]{1,8}", stream[position:end]) if end >= 0 else None
        if not size:
            return bytes(out), len(stream)
        count = int(size.group(), 16)
        if not count:
            return bytes(out), end + 4
        out += stream[end + 2:end + 2 + count]
        position = end + 2 + count + 2


def logins(stream: bytes) -> Iterator[Tuple[str, str]]:
    """Find passwords sent in the clear (FTP, POP3, IMAP, HTTP)."""
    def text(raw): return raw.decode("utf-8", "replace")

    user = re.search(rb"(?im)^USER (\S+)", stream)
    for password in re.findall(rb"(?im)^PASS (\S+)", stream):
        yield text(user.group(1)) if user else "?", text(password)
    for user, password in re.findall(rb"(?im)^\S+ LOGIN \"?([^\s\"]+)\"? \"?([^\s\"]+)", stream):
        yield text(user), text(password)
    for encoded in re.findall(rb"(?im)^Authorization: Basic ([A-Za-z0-9+/=]+)", stream):
        try:
            user, _, password = base64.b64decode(encoded).partition(b":")
        except ValueError:
            continue
        yield text(user), text(password)
    fields = dict(re.findall(rb"(?i)\b((?:user|login|email|pass|pwd)\w*)=([^&\s]+)", stream))
    names = [v for k, v in fields.items() if not re.match(rb"(?i)pass|pwd", k)]
    for key, value in fields.items():
        if re.match(rb"(?i)pass|pwd", key):
            yield (text(urllib.parse.unquote_to_bytes(names[0])) if names else "?",
                   text(urllib.parse.unquote_to_bytes(value)))


@check("pcap")
def read_capture(engine: Engine, item: Item) -> None:
    streams: Dict[tuple, List[Tuple[int, bytes]]] = {}
    current: Dict[tuple, tuple] = {}
    datagrams: Dict[tuple, List[bytes]] = defaultdict(list)
    pings: Dict[tuple, List[bytes]] = defaultdict(list)
    queries: Dict[Tuple[int, bytes], None] = {}
    protocols, talkers, links = Counter(), Counter(), Counter()
    total = 0
    for link, frame in frames(item.data):
        total += 1
        links[link] += 1
        if total % 2000 == 0 and engine.out_of_time():
            break
        packet = parse(link, frame)
        if not packet:
            protocols["other"] += 1
            continue
        protocols[packet.protocol] += 1
        talkers[tuple(sorted((packet.source, packet.target)))] += 1
        route = packet[1:5]
        if packet.protocol == "TCP":
            if packet.flags & 2 or route not in current:  # SYN: a new connection
                current[route] = route + (len(streams),)
                streams[current[route]] = []
            if packet.payload:
                streams[current[route]].append((packet.sequence, packet.payload))
        elif packet.protocol == "UDP":
            if 53 in route[2:] or 5353 in route[2:]:
                name = _query_name(packet.payload)
                if name:
                    queries[packet.payload[:2], name] = None
            elif packet.payload:
                datagrams[route].append(packet.payload)
        elif packet.payload:
            pings[packet.source, packet.target, packet.flags].append(packet.payload)

    engine.report.summary += [
        f"{total:,} packets: " + ", ".join(f"{n:,} {p}" for p, n in protocols.most_common()),
        *(f"{a} <-> {b}: {n:,} packets" for (a, b), n in talkers.most_common(5))]
    if links[105] or links[127]:
        engine.report.note("This is a Wi-Fi capture. If it is encrypted, crack it with "
                           "aircrack-ng, then open the decrypted capture.")

    whole = [(route, reassemble(parts)) for route, parts in streams.items() if parts]
    whole.sort(key=lambda entry: len(entry[1]))
    if len(whole) > MAX_STREAMS:
        engine.report.note(f"Only {MAX_STREAMS} of {len(whole)} TCP streams were examined.")
    if any(data[:2] == b"\x16\x03" for _, data in whole):
        engine.report.note("Some traffic is encrypted with TLS. If the challenge includes a key "
                           "log, load it in Wireshark (Preferences, Protocols, TLS).")
    for (source, target, sport, dport, _), data in whole[:MAX_STREAMS]:
        steps = item.steps + (f"TCP {source}:{sport} to {target}:{dport}",)
        for user, password in logins(data):
            engine.report.note(f"Login sent in the clear: {user} / {password}")
            engine.clues += [user, password]
        messages = list(http_messages(data))
        if not messages:
            engine.add(data, steps)
            continue
        engine.add(b"\n\n".join(head for head, _ in messages), steps + ("HTTP headers",))
        for _, body in messages:
            engine.add(body, steps + ("HTTP body",))
    for (source, target, sport, dport), parts in list(datagrams.items())[:MAX_STREAMS]:
        engine.add(b"".join(parts), item.steps + (f"UDP {source}:{sport} to {target}:{dport}",))
    for (source, target, _), parts in pings.items():
        steps = item.steps + (f"ICMP {source} to {target}",)
        engine.add(b"".join(parts), steps)
        if len(parts) >= 4 and len({len(p) for p in parts}) == 1:
            # Smuggled a byte at a time: read down each column that changes.
            for column in list(zip(*parts))[:64]:
                if len(set(column)) > 3:
                    _examine(engine, bytes(column), steps + ("one byte per packet",))
    _dns_tunnels(engine, item, [name for _, name in queries])


def _examine(engine: Engine, data: bytes, steps: Tuple[str, ...]) -> None:
    engine.report.flags += engine.finder.scan(data, steps)
    try_decode(engine, data, steps)


def _query_name(message: bytes) -> bytes:
    if len(message) < 17 or message[2] & 0x80:  # responses repeat the question
        return b""
    labels, position = [], 12
    while position < len(message) and 0 < message[position] < 64:
        labels.append(message[position + 1:position + 1 + message[position]])
        position += 1 + message[position]
    return b".".join(labels)


def _dns_tunnels(engine: Engine, item: Item, names: List[bytes]) -> None:
    """Join the varying parts of queries to one domain and try to decode them."""
    domains = defaultdict(list)
    for name in names:
        labels = name.split(b".")
        if len(labels) > 2:
            domains[b".".join(labels[-2:])].append(labels[:-2])
    for domain, prefixes in domains.items():
        if len(prefixes) < 2 and len(b"".join(prefixes[0])) < 16:
            continue
        steps = item.steps + (f"DNS queries to {domain.decode('utf-8', 'replace')}",)
        for joined in dict.fromkeys((b"".join(p[0] for p in prefixes),
                                     b"".join(b"".join(p) for p in prefixes))):
            _examine(engine, joined, steps)
