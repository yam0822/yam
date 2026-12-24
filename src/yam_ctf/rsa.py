"""Attack weak RSA: small exponents, bad primes, reused values and leaked parts."""

from __future__ import annotations

import base64
import random
import re
import time
from math import gcd, isqrt
from typing import Dict, Iterator, List, Optional, Tuple

from .decode import Decoded, Solution
from .engine import Engine, Item, last_resort
from .flags import FlagFinder
from .identify import is_text

Values = Dict[str, List[int]]
SECONDS = 12

_ALIASES = {"modulus": "n", "exponent": "e", "ct": "c", "cipher": "c", "ciphertext": "c",
            "enc": "c", "totient": "phi", "private": "d"}
_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(phi|dp|dq|modulus|exponent|ciphertext|cipher|ct|enc|totient|private|"
    r"[necdpq])(?:\(n\))?_?\d*\s*[:=]\s*(0x[0-9a-f]+|\d+)")


# ---- Input ----

def read_values(text: str) -> Values:
    """Collect n, e, c and so on from lines such as "n = 123" or "c1: 0xff", and from PEM keys."""
    values: Values = {}
    for name, number in _ASSIGNMENT.findall(text):
        name = name.lower()
        try:
            values.setdefault(_ALIASES.get(name, name), []).append(int(number, 0))
        except ValueError:  # "007", or thousands of digits
            if len(number) < 4000 and number.isdigit():
                values.setdefault(_ALIASES.get(name, name), []).append(int(number))
    for body in re.findall(r"-----BEGIN (?:RSA )?(?:PUBLIC|PRIVATE) KEY-----([^-]+)-----END", text):
        try:
            numbers = _der_integers(base64.b64decode(body))
        except (ValueError, IndexError):
            continue
        if len(numbers) >= 9:  # version, n, e, d, p, q, ...
            for name, number in zip("ned", numbers[-8:]):
                values.setdefault(name, []).append(number)
        elif len(numbers) == 2:
            for name, number in zip("ne", numbers):
                values.setdefault(name, []).append(number)
    return values


def _der_integers(data: bytes, depth: int = 0) -> List[int]:
    found, position = [], 0
    while position + 2 <= len(data) and depth < 8:
        tag, size = data[position], data[position + 1]
        position += 2
        if size & 0x80:
            count = size & 0x7F
            size = int.from_bytes(data[position:position + count], "big")
            position += count
        body = data[position:position + size]
        position += size
        if tag == 0x02:
            found.append(int.from_bytes(body, "big"))
        elif tag == 0x30:
            found += _der_integers(body, depth + 1)
        elif tag == 0x03 and body[1:2] == b"\x30":
            found += _der_integers(body[1:], depth + 1)
        elif tag == 0x04 and body[:1] == b"\x30":
            found += _der_integers(body, depth + 1)
    return found


# ---- Arithmetic ----

def root(value: int, degree: int) -> Tuple[int, bool]:
    """The integer root, and whether it is exact."""
    if value < 2:
        return value, True
    guess = 1 << -(-value.bit_length() // degree)
    while True:
        better = ((degree - 1) * guess + value // guess ** (degree - 1)) // degree
        if better >= guess:
            return guess, guess ** degree == value
        guess = better


def is_prime(n: int) -> bool:
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n < 2 or any(n % p == 0 for p in small):
        return n in small
    d, twos = n - 1, 0
    while d % 2 == 0:
        d, twos = d // 2, twos + 1
    for base in small:
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _inverse(a: int, n: int) -> Optional[int]:
    try:
        return pow(a, -1, n)
    except ValueError:
        return None


def _rho(n: int, deadline: float) -> Optional[int]:
    """Pollard's rho: finds a factor of small moduli."""
    while time.monotonic() < deadline:
        y, c, m, g, r, q = random.randrange(1, n), random.randrange(1, n), 256, 1, 1, 1
        x = saved = y
        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                saved = y
                for _ in range(min(m, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = gcd(q, n)
                k += m
                if time.monotonic() > deadline:
                    return None
            r *= 2
        if g == n:
            g = 1
            while g == 1:
                saved = (saved * saved + c) % n
                g = gcd(abs(x - saved), n)
        if g != n:
            return g
    return None


def _split(n: int, deadline: float) -> Iterator[Tuple[str, Optional[int]]]:
    """Look for one factor of n, quickest methods first."""
    yield "small factor", next((p for p in range(2, 100_000) if n % p == 0), None)
    square = isqrt(n)
    yield "n is a square", square if square * square == n else None

    def fermat() -> Optional[int]:
        a, stop = square + 1, min(deadline, time.monotonic() + 2)
        while time.monotonic() < stop:
            for _ in range(200):
                b = isqrt(a * a - n)
                if b * b == a * a - n:
                    return a - b
                a += 1
        return None

    def smooth() -> Optional[int]:  # Pollard's p-1
        value, stop = 2, min(deadline, time.monotonic() + 3)
        for k in range(2, 200_000):
            value = pow(value, k, n)
            if k % 500 == 0:
                g = gcd(value - 1, n)
                if 1 < g < n:
                    return g
                if g == n or time.monotonic() > stop:
                    return None
        return None

    yield "primes too close together", fermat()
    if n.bit_length() > 130:
        yield "p-1 has only small factors", smooth()
    else:
        yield "small modulus", _rho(n, deadline)


def factor(n: int, deadline: float) -> Optional[Tuple[str, List[int]]]:
    """Factor n completely, or give up."""
    if is_prime(n):
        return "n is prime", [n]
    for label, p in _split(n, deadline):
        if p and 1 < p < n:
            primes = []
            for part in (p, n // p):
                if is_prime(part):
                    primes.append(part)
                    continue
                rest = factor(part, deadline)
                if not rest:
                    return None
                primes += rest[1]
            return label, primes
    return None


def _wiener(n: int, e: int) -> Optional[int]:
    """Recover a small private exponent from the continued fraction of e/n."""
    a, b, k0, k1, d0, d1 = e, n, 0, 1, 1, 0
    while b:
        q = a // b
        a, b = b, a % b
        k0, k1, d0, d1 = k1, q * k1 + k0, d1, q * d1 + d0
        if k1 and (e * d1 - 1) % k1 == 0:
            phi = (e * d1 - 1) // k1
            total = n - phi + 1
            gap = total * total - 4 * n
            if gap >= 0 and isqrt(gap) ** 2 == gap:
                return d1
    return None


# ---- Attacks ----

def attacks(values: Values, deadline: float) -> Iterator[Tuple[str, int]]:
    """Yield (method, message) for everything that works."""
    ps, qs = values.get("p", []), values.get("q", [])
    ns = values.get("n") or [p * q for p, q in zip(ps, qs)]
    cs, es = values.get("c", []), values.get("e") or [65537]
    if not ns or not cs or min(ns) < 6:
        return
    cases = [(ns[min(i, len(ns) - 1)], es[min(i, len(es) - 1)], c) for i, c in enumerate(cs)]

    def with_primes(primes: List[int], n: int, e: int, c: int) -> Optional[int]:
        phi = 1
        for p in set(primes):
            phi *= (p - 1) * p ** (primes.count(p) - 1)
        d = _inverse(e, phi)
        return pow(c, d, n) if d is not None else None

    for n, e, c in cases:
        for d in values.get("d", []):
            yield "private key given", pow(c, d, n)
        for phi in values.get("phi", []):
            d = _inverse(e, phi)
            if d is not None:
                yield "phi given", pow(c, d, n)
        for p in ps + qs:
            if 1 < p < n and n % p == 0:
                rest = factor(n // p, deadline)
                if rest and is_prime(p):
                    message = with_primes([p, *rest[1]], n, e, c)
                    if message is not None:
                        yield "prime given", message
        for part in values.get("dp", []) + values.get("dq", []):
            p = gcd(pow(2, e * part, n) - 2, n)
            if 1 < p < n:
                yield "leaked dp", pow(c % p, part, p)
                message = with_primes([p, n // p], n, e, c)
                if message is not None:
                    yield "leaked dp", message
    for n, e, c in cases:
        if 1 < e <= 17:
            for k in range(2000):
                message, exact = root(c + k * n, e)
                if exact:
                    yield f"small exponent e={e}", message
                    break
    for i, (n, e, c) in enumerate(cases):
        for n2, e2, c2 in cases[i + 1:]:
            if n == n2 and gcd(e, e2) == 1 and e != e2:
                a = pow(e, -1, e2)
                b = (1 - a * e) // e2
                if gcd(c2, n) == 1:
                    yield "same modulus used twice", pow(c, a, n) * pow(c2, b, n) % n
    by_exponent: Dict[int, Dict[int, int]] = {}
    for n, e, c in cases:
        by_exponent.setdefault(e, {})[n] = c
    for e, pairs in by_exponent.items():
        if 1 < e <= len(pairs) and e < 100:
            total, modulus = 0, 1
            for n, c in pairs.items():
                inverse = _inverse(modulus, n)
                if inverse is None:
                    break
                total += modulus * ((c - total) * inverse % n)
                modulus *= n
            else:
                message, exact = root(total, e)
                if exact:
                    yield f"same message sent {len(pairs)} times", message
    for n, e, c in cases:
        for other in ns:
            p = gcd(n, other)
            if 1 < p < n:
                message = with_primes([p, n // p], n, e, c)
                if message is not None:
                    yield "two keys share a prime", message
    for n, e, c in cases:
        d = _wiener(n, e)
        if d:
            yield "small private exponent", pow(c, d, n)
        found = factor(n, deadline)
        if found:
            message = with_primes(found[1], n, e, c)
            if message is not None:
                yield found[0], message


def solve(values: Values, finder: FlagFinder, seconds: float = SECONDS) -> Solution:
    deadline = time.monotonic() + seconds
    fallback = None
    for method, number in attacks(values, deadline):
        data = number.to_bytes((number.bit_length() + 7) // 8, "big")
        if data[:1] == b"\x02" and b"\x00" in data[9:]:  # PKCS#1 padding
            data = data[data.index(b"\x00", 9) + 1:]
        steps = (f"RSA, {method}",)
        flags = finder.scan(data, steps)
        decimal = str(number)
        if not flags and len(decimal) < 2000 and is_text(data) is False:
            # Some challenges write each character as its decimal code.
            codes = re.fullmatch(r"(?:1[0-2]\d|[3-9]\d)+", decimal)
            if codes:
                data = bytes(int(c) for c in re.findall(r"1[0-2]\d|[3-9]\d", decimal))
                flags = finder.scan(data, steps)
        found = Solution(flags, [Decoded(data, steps)])
        if flags or (is_text(data) and len(data) >= 3):
            return found
        fallback = fallback or Solution([], [Decoded(
            f"RSA was broken, but the message is not text: 0x{number:x}".encode(), steps)])
    return fallback or Solution([], [])


def looks_like_rsa(values: Values) -> bool:
    return bool(values.get("c") and (values.get("n") or (values.get("p") and values.get("q"))))


@last_resort("text")
def break_rsa(engine: Engine, item: Item) -> None:
    values = read_values(item.data[:200_000].decode("utf-8", "replace"))
    if not values.get("n") and not values.get("c"):
        return
    if not looks_like_rsa(values):
        # The key and the message are often in separate files.
        for other in engine.report.examined:
            if other is item:
                continue
            if other.kind.category == "text":
                extra = read_values(other.data[:200_000].decode("utf-8", "replace"))
                for name in extra:
                    values.setdefault(name, extra[name])
            elif values.get("n") and 16 <= len(other.data) <= values["n"][0].bit_length() // 8 + 1:
                values.setdefault("c", []).append(int.from_bytes(other.data, "big"))
    if not looks_like_rsa(values):
        return
    solution = solve(values, engine.finder, min(SECONDS, engine.time_left()))
    engine.report.flags += [f._replace(steps=item.steps + f.steps) for f in solution.flags]
    engine.report.decoded += [Decoded(d.data, item.steps + d.steps) for d in solution.decoded]
    if not solution.decoded:
        engine.report.note("This looks like RSA, but the usual attacks failed. Look up n on "
                           "factordb.com, or try RsaCtfTool.")
